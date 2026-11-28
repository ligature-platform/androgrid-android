package com.androgrid.worker.network

import android.os.Build
import android.os.CancellationSignal
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NoRouteToHostException
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import kotlin.coroutines.resume

/**
 * Non-blocking TCP socket reachability prober with strict cancellation and resource cleanup.
 *
 * Connects an outbound TCP client socket with strict timeout bounds,
 * verifying station-to-station routing and host firewall permissions
 * before initiating heavyweight mTLS certificate exchange or gRPC streaming.
 *
 * Strictly adheres to [INV-001]: Opens ONLY outbound client sockets and immediately closes them.
 * On coroutine cancellation or supersession, actively aborts pending connection attempts
 * by closing the underlying native socket via [suspendCancellableCoroutine] cancellation callback,
 * freeing carrier threads immediately without waiting for OS socket timeouts.
 *
 * Platform DNS Resolution & API-28 Limitation:
 * - Numeric IPv4 literals, numeric IPv6 literals, or NSD-resolved addresses connect directly via cancellable outbound sockets.
 * - Ordinary hostnames on API 29+ use the platform DnsResolver with CancellationSignal within a single unified timeout budget.
 * - Ordinary hostnames on API 28 with no numeric/NSD address return [PreFlightProbeResult.DiagnosticUnavailable],
 *   preserving hostname enrollment and certificate verification without false unreachable or false reachable states.
 *
 * Traces to: [REQ-OP-001], [INV-001], [INV-002], Gate L-02
 */
object SocketReachabilityProber {

    @androidx.annotation.VisibleForTesting
    internal var dnsResolverOverride: (suspend (String, Int) -> InetAddress?)? = null

    @androidx.annotation.VisibleForTesting
    internal var socketConnectorOverride: (suspend (InetAddress, String, Int, Int) -> PreFlightProbeResult)? = null

    /**
     * Probes TCP reachability to specified host and port within an overall timeout deadline.
     *
     * @param host Host IPv4/IPv6 address or hostname to probe.
     * @param port TCP port to probe (must be between 1 and 65535).
     * @param timeoutMs Total connection timeout budget in milliseconds (must be > 0, default 2000 ms).
     * @return [PreFlightProbeResult.Reachable], [PreFlightProbeResult.Unreachable], or [PreFlightProbeResult.DiagnosticUnavailable].
     */
    suspend fun probe(
        host: String,
        port: Int,
        timeoutMs: Int = 2000
    ): PreFlightProbeResult {
        if (host.isBlank()) {
            return PreFlightProbeResult.Unreachable(
                host = host,
                port = port,
                message = "Target host is blank",
                actionableAdvice = "Please provide a valid IPv4 or IPv6 address or hostname."
            )
        }

        if (port !in 1..65535) {
            return PreFlightProbeResult.Unreachable(
                host = host,
                port = port,
                message = "Port $port is outside valid range (1-65535)",
                actionableAdvice = "Specify a valid port (default: 50051)."
            )
        }

        if (timeoutMs <= 0) {
            return PreFlightProbeResult.Unreachable(
                host = host,
                port = port,
                message = "Timeout must be greater than zero",
                actionableAdvice = "Specify a positive timeout value in milliseconds."
            )
        }

        val cleanHost = host.trim().trimStart('[').trimEnd(']')
        val startNano = System.nanoTime()

        return withTimeoutOrNull(timeoutMs.toLong() + 50L) {
            // Fast-path: Numeric IPv4 or IPv6 literal constructed without DNS lookup
            if (isNumericIp(cleanHost)) {
                val addr = try {
                    if (isIpv4Literal(cleanHost)) {
                        InetAddress.getByAddress(parseIpv4Bytes(cleanHost))
                    } else {
                        InetAddress.getByName(cleanHost)
                    }
                } catch (e: Exception) {
                    return@withTimeoutOrNull PreFlightProbeResult.Unreachable(
                        host = host,
                        port = port,
                        message = "Invalid numeric IP address: ${e.message}",
                        actionableAdvice = "Please specify a valid IPv4 or IPv6 address."
                    )
                }
                val elapsedMs = ((System.nanoTime() - startNano) / 1_000_000L).toInt()
                val remainingMs = (timeoutMs - elapsedMs).coerceAtLeast(1)
                return@withTimeoutOrNull socketConnectorOverride?.invoke(addr, host, port, remainingMs)
                    ?: connectOutboundSocket(addr, host, port, remainingMs)
            }

            val resolvedAddr = if (dnsResolverOverride != null) {
                val elapsedMsBeforeDns = ((System.nanoTime() - startNano) / 1_000_000L).toInt()
                val remainingForDns = (timeoutMs - elapsedMsBeforeDns)
                if (remainingForDns <= 0) {
                    return@withTimeoutOrNull PreFlightProbeResult.Unreachable(
                        host = host,
                        port = port,
                        message = "Connection timed out after ${timeoutMs}ms",
                        actionableAdvice = "Overall probe deadline exceeded prior to DNS resolution."
                    )
                }
                dnsResolverOverride?.invoke(cleanHost, remainingForDns)
            } else {
                // Platform check: On API 28 (Pie), asynchronous DNS is unavailable without blocking JVM lookups
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
                    return@withTimeoutOrNull PreFlightProbeResult.DiagnosticUnavailable(
                        host = host,
                        port = port,
                        message = "Asynchronous hostname DNS pre-flight diagnostic is unavailable on Android API 28 without numeric IP or NSD address.",
                        actionableAdvice = "You can proceed directly with hostname enrollment, or specify an IPv4/IPv6 address for reachability pre-flight verification."
                    )
                }

                // API 29+ (Android Q+): Platform DnsResolver with CancellationSignal within caller budget
                val elapsedMsBeforeDns = ((System.nanoTime() - startNano) / 1_000_000L).toInt()
                val remainingForDns = (timeoutMs - elapsedMsBeforeDns)
                if (remainingForDns <= 0) {
                    return@withTimeoutOrNull PreFlightProbeResult.Unreachable(
                        host = host,
                        port = port,
                        message = "Connection timed out after ${timeoutMs}ms",
                        actionableAdvice = "Overall probe deadline exceeded prior to DNS resolution."
                    )
                }
                resolveHostnameAsync(cleanHost, remainingForDns)
            } ?: return@withTimeoutOrNull PreFlightProbeResult.Unreachable(
                host = host,
                port = port,
                message = "Unknown host: cannot resolve $host",
                actionableAdvice = "Cannot resolve hostname '$host'. Verify DNS/mDNS reachability or use a direct IPv4/IPv6 address."
            )

            val elapsedMsAfterDns = ((System.nanoTime() - startNano) / 1_000_000L).toInt()
            val remainingForConnect = (timeoutMs - elapsedMsAfterDns)
            if (remainingForConnect <= 0) {
                return@withTimeoutOrNull PreFlightProbeResult.Unreachable(
                    host = host,
                    port = port,
                    message = "Connection timed out after ${timeoutMs}ms",
                    actionableAdvice = "DNS resolution consumed the total pre-flight probe budget of ${timeoutMs}ms."
                )
            }

            socketConnectorOverride?.invoke(resolvedAddr, host, port, remainingForConnect)
                ?: connectOutboundSocket(resolvedAddr, host, port, remainingForConnect)
        } ?: PreFlightProbeResult.Unreachable(
            host = host,
            port = port,
            message = "Connection timed out after ${timeoutMs}ms",
            actionableAdvice = "Host unreachable on port $port within ${timeoutMs}ms total budget. Check host firewall or network isolation."
        )
    }

    private suspend fun resolveHostnameAsync(host: String, timeoutMs: Int): InetAddress? {
        return withTimeoutOrNull(timeoutMs.toLong()) {
            suspendCancellableCoroutine { continuation ->
                val signal = CancellationSignal()
                continuation.invokeOnCancellation {
                    signal.cancel()
                }
                try {
                    android.net.DnsResolver.getInstance().query(
                        null,
                        host,
                        android.net.DnsResolver.FLAG_EMPTY,
                        { command -> command.run() },
                        signal,
                        object : android.net.DnsResolver.Callback<List<InetAddress>> {
                            override fun onAnswer(answer: List<InetAddress>, rcode: Int) {
                                if (continuation.isActive) {
                                    val ip = answer.firstOrNull { it is java.net.Inet4Address } ?: answer.firstOrNull()
                                    continuation.resume(ip)
                                }
                            }

                            override fun onError(error: android.net.DnsResolver.DnsException) {
                                if (continuation.isActive) {
                                    continuation.resume(null)
                                }
                            }
                        }
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                    if (continuation.isActive) {
                        continuation.resume(null)
                    }
                }
            }
        }
    }

    private suspend fun connectOutboundSocket(
        inetAddress: InetAddress,
        host: String,
        port: Int,
        timeoutMs: Int
    ): PreFlightProbeResult {
        val result = withTimeoutOrNull(timeoutMs.toLong() + 50L) {
            withContext(Dispatchers.IO) {
                suspendCancellableCoroutine { continuation ->
                    val socket = Socket()

                    continuation.invokeOnCancellation {
                        try {
                            socket.close()
                        } catch (_: Throwable) {}
                    }

                    try {
                        val endpoint = InetSocketAddress(inetAddress, port)
                        if (!continuation.isActive) {
                            return@suspendCancellableCoroutine
                        }
                        socket.connect(endpoint, timeoutMs.coerceAtLeast(1))
                        if (continuation.isActive) {
                            continuation.resume(PreFlightProbeResult.Reachable)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: SocketTimeoutException) {
                        if (continuation.isActive) {
                            continuation.resume(
                                PreFlightProbeResult.Unreachable(
                                    host = host,
                                    port = port,
                                    message = "Connection timed out after ${timeoutMs}ms",
                                    actionableAdvice = "Host unreachable on port $port. Check host firewall (Windows Defender Public profile) or AP station isolation."
                                )
                            )
                        }
                    } catch (e: NoRouteToHostException) {
                        if (continuation.isActive) {
                            continuation.resume(
                                PreFlightProbeResult.Unreachable(
                                    host = host,
                                    port = port,
                                    message = "No route to host: ${e.message}",
                                    actionableAdvice = "Cannot route to $host. Verify Wi-Fi network association and subnet reachability."
                                )
                            )
                        }
                    } catch (e: ConnectException) {
                        if (continuation.isActive) {
                            continuation.resume(
                                PreFlightProbeResult.Unreachable(
                                    host = host,
                                    port = port,
                                    message = "Connection refused on port $port: ${e.message}",
                                    actionableAdvice = "Port $port connection refused. Verify the AndroGrid orchestrator daemon is running on $host."
                                )
                            )
                        }
                    } catch (e: UnknownHostException) {
                        if (continuation.isActive) {
                            continuation.resume(
                                PreFlightProbeResult.Unreachable(
                                    host = host,
                                    port = port,
                                    message = "Unknown host: ${e.message}",
                                    actionableAdvice = "Cannot resolve hostname '$host'. On API 28 / legacy Wi-Fi, use direct IPv4 address fallback or QR pairing."
                                )
                            )
                        }
                    } catch (e: SocketException) {
                        if (continuation.isActive) {
                            continuation.resume(
                                PreFlightProbeResult.Unreachable(
                                    host = host,
                                    port = port,
                                    message = "Socket error: ${e.message}",
                                    actionableAdvice = "Check network connectivity and interface routing."
                                )
                            )
                        }
                    } catch (e: IOException) {
                        if (continuation.isActive) {
                            continuation.resume(
                                PreFlightProbeResult.Unreachable(
                                    host = host,
                                    port = port,
                                    message = "Network I/O error: ${e.message}",
                                    actionableAdvice = "Failed to establish TCP socket to $host:$port. Check network permissions and firewall rules."
                                )
                            )
                        }
                    } finally {
                        try {
                            if (!socket.isClosed) {
                                socket.close()
                            }
                        } catch (_: Throwable) {}
                    }
                }
            }
        }

        return result ?: PreFlightProbeResult.Unreachable(
            host = host,
            port = port,
            message = "Connection timed out after ${timeoutMs}ms",
            actionableAdvice = "Host unreachable on port $port within timeout budget. Check host firewall or network reachability."
        )
    }

    internal fun isNumericIp(text: String): Boolean {
        val trimmed = text.trim().trimStart('[').trimEnd(']')
        if (isIpv4Literal(trimmed)) return true
        return isIpv6Literal(trimmed)
    }

    internal fun isIpv4Literal(text: String): Boolean {
        val parts = text.split('.')
        if (parts.size != 4) return false
        return parts.all { part ->
            part.isNotEmpty() && part.length <= 3 && part.all { it in '0'..'9' } && part.toInt() in 0..255
        }
    }

    internal fun isIpv6Literal(text: String): Boolean {
        if (!text.contains(':')) return false
        return try {
            val addr = InetAddress.getByName(text)
            addr is java.net.Inet6Address
        } catch (_: Throwable) {
            false
        }
    }

    internal fun parseIpv4Bytes(text: String): ByteArray {
        val parts = text.split('.')
        return ByteArray(4) { i -> parts[i].toInt().toByte() }
    }
}
