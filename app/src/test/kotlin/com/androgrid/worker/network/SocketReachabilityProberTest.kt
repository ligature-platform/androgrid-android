package com.androgrid.worker.network

import com.google.common.truth.Truth.assertThat
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Test
import java.net.InetAddress
import java.net.ServerSocket

/**
 * Unit tests for [SocketReachabilityProber] verifying non-blocking TCP socket pre-flight checks,
 * actionable diagnostics, error classification, shared DNS/connect deadline, and cancellation.
 *
 * Traces to: [REQ-OP-001], [INV-001], [INV-002], Gate L-02
 */
class SocketReachabilityProberTest {

    @After
    fun tearDown() {
        SocketReachabilityProber.dnsResolverOverride = null
        SocketReachabilityProber.socketConnectorOverride = null
    }

    @Test
    fun probe_openListeningSocket_returnsReachable() = runBlocking {
        val server = ServerSocket(0)
        val port = server.localPort
        try {
            val result = SocketReachabilityProber.probe("127.0.0.1", port, timeoutMs = 1000)
            assertThat(result).isInstanceOf(PreFlightProbeResult.Reachable::class.java)
        } finally {
            server.close()
        }
    }

    @Test
    fun probe_closedPort_returnsConnectionRefusedWithGuidance() = runBlocking {
        val server = ServerSocket(0)
        val closedPort = server.localPort
        server.close()

        val result = SocketReachabilityProber.probe("127.0.0.1", closedPort, timeoutMs = 1000)
        assertThat(result).isInstanceOf(PreFlightProbeResult.Unreachable::class.java)
        val unreachable = result as PreFlightProbeResult.Unreachable
        assertThat(unreachable.host).isEqualTo("127.0.0.1")
        assertThat(unreachable.port).isEqualTo(closedPort)
        assertThat(unreachable.actionableAdvice).contains("orchestrator daemon")
    }

    @Test
    fun probe_blankHost_returnsUnreachable() = runBlocking {
        val result = SocketReachabilityProber.probe("", 50051)
        assertThat(result).isInstanceOf(PreFlightProbeResult.Unreachable::class.java)
        val unreachable = result as PreFlightProbeResult.Unreachable
        assertThat(unreachable.message).contains("blank")
    }

    @Test
    fun probe_invalidPort_returnsUnreachable() = runBlocking {
        val result1 = SocketReachabilityProber.probe("127.0.0.1", 0)
        val result2 = SocketReachabilityProber.probe("127.0.0.1", 70000)

        assertThat(result1).isInstanceOf(PreFlightProbeResult.Unreachable::class.java)
        assertThat(result2).isInstanceOf(PreFlightProbeResult.Unreachable::class.java)
    }

    @Test
    fun probe_numericIpLiteral_bypassesDnsResolution() = runBlocking {
        var dnsCalled = false
        SocketReachabilityProber.dnsResolverOverride = { _, _ ->
            dnsCalled = true
            throw AssertionError("DNS must not be called for numeric IP literals")
        }
        val server = ServerSocket(0)
        val port = server.localPort
        try {
            val resultIpv4 = SocketReachabilityProber.probe("127.0.0.1", port, timeoutMs = 500)
            assertThat(resultIpv4).isInstanceOf(PreFlightProbeResult.Reachable::class.java)
            assertThat(dnsCalled).isFalse()

            val resultIpv6 = SocketReachabilityProber.probe("::1", port, timeoutMs = 500)
            assertThat(dnsCalled).isFalse()

            val resultBracketedIpv6 = SocketReachabilityProber.probe("[::1]", port, timeoutMs = 500)
            assertThat(dnsCalled).isFalse()
        } finally {
            server.close()
        }
    }

    @Test
    fun probe_numericIpv6_doesNotInvokeDnsResolution() = runBlocking {
        // Assert isNumericIp directly classifies numeric IPv6 literal without hostname lookup
        assertThat(SocketReachabilityProber.isNumericIp("::1")).isTrue()
        assertThat(SocketReachabilityProber.isNumericIp("[::1]")).isTrue()
        assertThat(SocketReachabilityProber.isNumericIp("2001:db8::1")).isTrue()
        assertThat(SocketReachabilityProber.isNumericIp("192.168.1.50")).isTrue()
        assertThat(SocketReachabilityProber.isNumericIp("cluster.internal")).isFalse()

        // Numeric loopback IPv6 should be recognized as numeric without hostname resolution
        val server = ServerSocket(0)
        val port = server.localPort
        try {
            val result = SocketReachabilityProber.probe("::1", port, timeoutMs = 1000)
            // Must never return DiagnosticUnavailable (which is reserved for unresolved hostnames on API 28)
            assertThat(result).isNotInstanceOf(PreFlightProbeResult.DiagnosticUnavailable::class.java)
        } finally {
            server.close()
        }
    }

    @Test
    fun probe_bracketedIpv6_doesNotInvokeDnsResolution() = runBlocking {
        assertThat(SocketReachabilityProber.isNumericIp("[::1]")).isTrue()
        val server = ServerSocket(0)
        val port = server.localPort
        try {
            val result = SocketReachabilityProber.probe("[::1]", port, timeoutMs = 1000)
            assertThat(result).isNotInstanceOf(PreFlightProbeResult.DiagnosticUnavailable::class.java)
        } finally {
            server.close()
        }
    }

    @Test
    fun probe_sharedDeadline_distributesBudgetAcrossDnsAndConnect() = runBlocking {
        var recordedConnectBudgetMs = -1
        SocketReachabilityProber.dnsResolverOverride = { _, _ ->
            delay(100)
            InetAddress.getByName("127.0.0.1")
        }
        SocketReachabilityProber.socketConnectorOverride = { _, _, _, remainingMs ->
            recordedConnectBudgetMs = remainingMs
            PreFlightProbeResult.Reachable
        }

        val totalBudget = 300
        val startNano = System.nanoTime()
        val result = SocketReachabilityProber.probe("custom.hostname", 50051, timeoutMs = totalBudget)
        val elapsedMs = (System.nanoTime() - startNano) / 1_000_000L

        assertThat(result).isInstanceOf(PreFlightProbeResult.Reachable::class.java)
        // Verify connect budget was reduced by the 100 ms spent on DNS (300 - 100 ~ 200 ms)
        assertThat(recordedConnectBudgetMs).isAtMost(220)
        assertThat(recordedConnectBudgetMs).isAtLeast(160)
        // Total duration must remain within allocated budget
        assertThat(elapsedMs).isLessThan(totalBudget.toLong() + 100L)
    }

    @Test
    fun probe_dnsConsumingFullBudget_failsFastWithoutAttemptingConnect() = runBlocking {
        var connectorInvoked = false
        SocketReachabilityProber.dnsResolverOverride = { _, remainingMs ->
            delay(remainingMs.toLong() + 10L)
            null
        }
        SocketReachabilityProber.socketConnectorOverride = { _, _, _, _ ->
            connectorInvoked = true
            PreFlightProbeResult.Reachable
        }

        val totalBudget = 250
        val startNano = System.nanoTime()
        val result = SocketReachabilityProber.probe("custom.hostname", 50051, timeoutMs = totalBudget)
        val elapsedMs = (System.nanoTime() - startNano) / 1_000_000L

        assertThat(result).isInstanceOf(PreFlightProbeResult.Unreachable::class.java)
        assertThat(connectorInvoked).isFalse()
        assertThat(elapsedMs).isLessThan(totalBudget.toLong() + 100L)
    }

    @Test
    fun probe_cancellation_cancelsOngoingProbeImmediately() = runBlocking {
        SocketReachabilityProber.dnsResolverOverride = { _, _ ->
            delay(5000)
            InetAddress.getByName("127.0.0.1")
        }

        val startNano = System.nanoTime()
        val job = launch {
            SocketReachabilityProber.probe("custom.hostname", 50051, timeoutMs = 4000)
        }
        delay(50)
        job.cancel()
        job.join()
        val elapsedMs = (System.nanoTime() - startNano) / 1_000_000L

        // Must cancel immediately (~50-100 ms), not wait for 4000 ms or 5000 ms
        assertThat(elapsedMs).isLessThan(200L)
    }

    @Test
    fun probe_boundedTimeout_doesNotExceedAllocatedBudget() = runBlocking {
        val startNano = System.nanoTime()
        val timeoutMs = 300
        val result = SocketReachabilityProber.probe("198.51.100.1", 50051, timeoutMs = timeoutMs)
        val elapsedMs = (System.nanoTime() - startNano) / 1_000_000L

        assertThat(result).isInstanceOf(PreFlightProbeResult.Unreachable::class.java)
        // Verify total duration does not exceed timeout budget plus small margin
        assertThat(elapsedMs).isLessThan(timeoutMs.toLong() + 150L)
    }

    @Test
    fun probe_unreachableHost_returnsFirewallOrIsolationGuidance() = runBlocking {
        val result = SocketReachabilityProber.probe("198.51.100.1", 50051, timeoutMs = 200)
        assertThat(result).isInstanceOf(PreFlightProbeResult.Unreachable::class.java)
        val unreachable = result as PreFlightProbeResult.Unreachable
        assertThat(unreachable.actionableAdvice).contains("firewall")
    }
}
