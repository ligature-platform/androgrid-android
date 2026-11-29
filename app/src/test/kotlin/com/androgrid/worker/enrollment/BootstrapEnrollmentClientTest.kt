package com.androgrid.worker.enrollment

import com.androgrid.v1.EnrollWorkerRequest
import com.androgrid.v1.EnrollWorkerResponse
import com.androgrid.v1.EnrollmentServiceGrpcKt
import com.androgrid.worker.network.TestCertificateFixtures
import com.google.common.truth.Truth.assertThat
import io.grpc.ManagedChannel
import io.grpc.Server
import io.grpc.inprocess.InProcessChannelBuilder
import io.grpc.inprocess.InProcessServerBuilder
import io.grpc.netty.shaded.io.grpc.netty.GrpcSslContexts
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.After
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Date
import java.util.concurrent.TimeUnit

/**
 * Hermetic unit tests for the Bootstrap Enrollment Client verifying gRPC exchanges,
 * Root CA certificate fingerprint pinning, and security rejection boundaries.
 *
 * Traces to: [INV-001], [INV-002], [NFR-SEC-001], [REQ-OP-001]
 */
class BootstrapEnrollmentClientTest {

    private lateinit var inProcessServer: Server
    private lateinit var inProcessChannel: ManagedChannel
    private val serverName = "bootstrap-enrollment-test-server"

    private val testCaCertPem = TestCertificateFixtures.CA_CERT_PEM
    private val testClientCertPem = TestCertificateFixtures.CLIENT_CERT_PEM

    private lateinit var validFingerprint: String

    @Before
    fun setUp() {
        validFingerprint = KeyEnrollmentUtils.computeSha256Fingerprint(testCaCertPem)
    }

    @After
    fun tearDown() {
        if (::inProcessChannel.isInitialized) inProcessChannel.shutdownNow()
        if (::inProcessServer.isInitialized) inProcessServer.shutdownNow()
    }

    @Test
    fun enroll_successfulExchange_returnsIssuedCertificates() = runBlocking {
        val fakeService = object : EnrollmentServiceGrpcKt.EnrollmentServiceCoroutineImplBase() {
            override suspend fun enrollWorker(request: EnrollWorkerRequest): EnrollWorkerResponse {
                assertThat(request.pairingToken).isEqualTo("valid-token-123")
                assertThat(request.nodeId).isEqualTo("worker_node_01")
                assertThat(request.csrPem).isNotEmpty()
                return EnrollWorkerResponse.newBuilder()
                    .setSuccess(true)
                    .setClientCertPem(testClientCertPem)
                    .setCaCertPem(testCaCertPem)
                    .build()
            }
        }

        inProcessServer = InProcessServerBuilder.forName(serverName)
            .directExecutor()
            .addService(fakeService)
            .build()
            .start()

        inProcessChannel = InProcessChannelBuilder.forName(serverName)
            .directExecutor()
            .build()

        val client = GrpcBootstrapEnrollmentClient(channelProvider = { _, _ -> inProcessChannel })

        val payload = EnrollmentPayload(
            clusterEndpoint = "127.0.0.1:50051",
            caFingerprint = validFingerprint,
            pairingToken = "valid-token-123"
        )

        val result = client.enroll(payload, csrPem = "-----BEGIN CERTIFICATE REQUEST-----\n...", effectiveNodeId = "worker_node_01")

        assertThat(result).isInstanceOf(EnrollmentResult.Success::class.java)
        val success = result as EnrollmentResult.Success
        assertThat(success.clientCertPem).isEqualTo(testClientCertPem)
        assertThat(success.caCertPem).isEqualTo(testCaCertPem)
    }

    @Test
    fun enroll_inProcess_preservesRoutingAndCanonicalHostValues() = runBlocking {
        var recordedHost: String? = null
        var recordedPort: Int? = null

        val fakeService = object : EnrollmentServiceGrpcKt.EnrollmentServiceCoroutineImplBase() {
            override suspend fun enrollWorker(request: EnrollWorkerRequest): EnrollWorkerResponse {
                return EnrollWorkerResponse.newBuilder()
                    .setSuccess(true)
                    .setClientCertPem(testClientCertPem)
                    .setCaCertPem(testCaCertPem)
                    .build()
            }
        }

        inProcessServer = InProcessServerBuilder.forName(serverName)
            .directExecutor()
            .addService(fakeService)
            .build()
            .start()

        inProcessChannel = InProcessChannelBuilder.forName(serverName)
            .directExecutor()
            .build()

        val client = GrpcBootstrapEnrollmentClient(channelProvider = { h, p ->
            recordedHost = h
            recordedPort = p
            inProcessChannel
        })

        val payload = EnrollmentPayload(
            clusterEndpoint = "https://cluster.internal:50051",
            caFingerprint = validFingerprint,
            pairingToken = "valid-token-123",
            directIp = "192.168.1.150",
            directPort = 50051
        )

        val result = client.enroll(payload, csrPem = "dummy-csr", effectiveNodeId = "worker_01")
        assertThat(result).isInstanceOf(EnrollmentResult.Success::class.java)

        // Socket routing targets directIp
        assertThat(recordedHost).isEqualTo("192.168.1.150")
        assertThat(recordedPort).isEqualTo(50051)

        // TLS authority preserves canonical hostname without URI scheme prefix
        assertThat(payload.resolveTlsAuthority()).isEqualTo("cluster.internal")
        assertThat(payload.parseCanonicalEndpoint()).isEqualTo(Pair("cluster.internal", 50051))
    }

    @Test
    fun enroll_realLoopbackTls_withDnsSanOnly_verifiesAgainstCanonicalHostAuthority() = runBlocking {
        val ecKpg = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val rootCaKeyPair = ecKpg.generateKeyPair()
        val serverKeyPair = ecKpg.generateKeyPair()

        val now = System.currentTimeMillis()
        val rootSigner = JcaContentSignerBuilder("SHA256withECDSA").build(rootCaKeyPair.private)

        // Generate Root CA cert
        val rootCaBuilder = JcaX509v3CertificateBuilder(
            X500Name("CN=AndroGrid Root CA"),
            BigInteger.valueOf(now),
            Date(now - 60_000),
            Date(now + 3_600_000),
            X500Name("CN=AndroGrid Root CA"),
            rootCaKeyPair.public
        )
        rootCaBuilder.addExtension(Extension.basicConstraints, true, BasicConstraints(true))
        rootCaBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        val rootCaCert = JcaX509CertificateConverter().getCertificate(rootCaBuilder.build(rootSigner))
        val rootCaFingerprint = KeyEnrollmentUtils.computeSha256Fingerprint(rootCaCert.encoded)

        // Generate Server cert with ONLY DNS SAN 'localhost' (no IP SAN)
        val serverCertBuilder = JcaX509v3CertificateBuilder(
            X500Name("CN=AndroGrid Root CA"),
            BigInteger.valueOf(now + 1),
            Date(now - 60_000),
            Date(now + 3_600_000),
            X500Name("CN=localhost"),
            serverKeyPair.public
        )
        serverCertBuilder.addExtension(Extension.basicConstraints, false, BasicConstraints(false))
        serverCertBuilder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature or KeyUsage.keyEncipherment))
        val altNames = GeneralNames(GeneralName(GeneralName.dNSName, "localhost"))
        serverCertBuilder.addExtension(Extension.subjectAlternativeName, false, altNames)
        val serverCert = JcaX509CertificateConverter().getCertificate(serverCertBuilder.build(rootSigner))

        val serverCertChainPem = "-----BEGIN CERTIFICATE-----\n" +
            java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(serverCert.encoded) +
            "\n-----END CERTIFICATE-----\n" +
            "-----BEGIN CERTIFICATE-----\n" +
            java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(rootCaCert.encoded) +
            "\n-----END CERTIFICATE-----\n"
        val serverKeyPem = "-----BEGIN PRIVATE KEY-----\n" +
            java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(serverKeyPair.private.encoded) +
            "\n-----END PRIVATE KEY-----\n"

        val fakeService = object : EnrollmentServiceGrpcKt.EnrollmentServiceCoroutineImplBase() {
            override suspend fun enrollWorker(request: EnrollWorkerRequest): EnrollWorkerResponse {
                return EnrollWorkerResponse.newBuilder()
                    .setSuccess(true)
                    .setClientCertPem(testClientCertPem)
                    .setCaCertPem(testCaCertPem)
                    .build()
            }
        }

        val grpcSslContext = GrpcSslContexts.forServer(
            serverCertChainPem.byteInputStream(),
            serverKeyPem.byteInputStream()
        ).build()
        val nettyServer = NettyServerBuilder.forPort(0)
            .sslContext(grpcSslContext)
            .addService(fakeService)
            .build()
            .start()

        val serverPort = nettyServer.port
        val client = GrpcBootstrapEnrollmentClient()

        // 1. Connection with direct IP "127.0.0.1" and override authority "localhost" must succeed
        val channelWithLocalhostAuthority = client.buildPinnedChannel(
            host = "127.0.0.1",
            port = serverPort,
            expectedFingerprintHex = rootCaFingerprint,
            tlsAuthority = "localhost"
        )
        try {
            val stub = EnrollmentServiceGrpcKt.EnrollmentServiceCoroutineStub(channelWithLocalhostAuthority)
            val response = stub.enrollWorker(
                EnrollWorkerRequest.newBuilder()
                    .setNodeId("worker_loopback_test")
                    .setPairingToken("tok-real-tls")
                    .setCsrPem("dummy-csr")
                    .build()
            )
            assertThat(response.success).isTrue()
        } finally {
            channelWithLocalhostAuthority.shutdownNow()
            channelWithLocalhostAuthority.awaitTermination(2, TimeUnit.SECONDS)
        }

        // 2. Connection with direct IP "127.0.0.1" and authority "127.0.0.1" must fail TLS
        // because the certificate only has DNS SAN 'localhost' and no IP SAN
        val channelWithIpAuthority = client.buildPinnedChannel(
            host = "127.0.0.1",
            port = serverPort,
            expectedFingerprintHex = rootCaFingerprint,
            tlsAuthority = "127.0.0.1"
        )
        try {
            val stub = EnrollmentServiceGrpcKt.EnrollmentServiceCoroutineStub(channelWithIpAuthority)
            val exception = assertThrows(Exception::class.java) {
                runBlocking {
                    stub.enrollWorker(
                        EnrollWorkerRequest.newBuilder()
                            .setNodeId("worker_loopback_fail")
                            .setPairingToken("tok-fail")
                            .setCsrPem("dummy-csr")
                            .build()
                    )
                }
            }
            assertThat(exception).isInstanceOf(io.grpc.StatusException::class.java)
            assertThat(exception.cause).isInstanceOf(javax.net.ssl.SSLException::class.java)
        } finally {
            channelWithIpAuthority.shutdownNow()
            channelWithIpAuthority.awaitTermination(2, TimeUnit.SECONDS)
            nettyServer.shutdownNow()
            nettyServer.awaitTermination(2, TimeUnit.SECONDS)
        }
    }

    @Test
    fun enroll_serverRejection_returnsFailureWithErrorMessage() = runBlocking {
        val fakeService = object : EnrollmentServiceGrpcKt.EnrollmentServiceCoroutineImplBase() {
            override suspend fun enrollWorker(request: EnrollWorkerRequest): EnrollWorkerResponse {
                return EnrollWorkerResponse.newBuilder()
                    .setSuccess(false)
                    .setErrorMessage("Ephemeral pairing token has expired")
                    .build()
            }
        }

        inProcessServer = InProcessServerBuilder.forName(serverName)
            .directExecutor()
            .addService(fakeService)
            .build()
            .start()

        inProcessChannel = InProcessChannelBuilder.forName(serverName)
            .directExecutor()
            .build()

        val client = GrpcBootstrapEnrollmentClient(channelProvider = { _, _ -> inProcessChannel })

        val payload = EnrollmentPayload(
            clusterEndpoint = "127.0.0.1:50051",
            caFingerprint = validFingerprint,
            pairingToken = "expired-token"
        )

        val result = client.enroll(payload, csrPem = "dummy-csr", effectiveNodeId = "worker_node_01")

        assertThat(result).isInstanceOf(EnrollmentResult.Failure::class.java)
        val failure = result as EnrollmentResult.Failure
        assertThat(failure.errorMessage).contains("Ephemeral pairing token has expired")
        assertThat(failure.isSecurityViolation).isFalse()
    }

    @Test
    fun enroll_caFingerprintMismatch_triggersSecurityViolation() = runBlocking {
        val fakeService = object : EnrollmentServiceGrpcKt.EnrollmentServiceCoroutineImplBase() {
            override suspend fun enrollWorker(request: EnrollWorkerRequest): EnrollWorkerResponse {
                return EnrollWorkerResponse.newBuilder()
                    .setSuccess(true)
                    .setClientCertPem(testClientCertPem)
                    .setCaCertPem(testCaCertPem)
                    .build()
            }
        }

        inProcessServer = InProcessServerBuilder.forName(serverName)
            .directExecutor()
            .addService(fakeService)
            .build()
            .start()

        inProcessChannel = InProcessChannelBuilder.forName(serverName)
            .directExecutor()
            .build()

        val client = GrpcBootstrapEnrollmentClient(channelProvider = { _, _ -> inProcessChannel })

        // Intentionally provide a different fingerprint in payload
        val forgedFingerprint = "0".repeat(64)
        val payload = EnrollmentPayload(
            clusterEndpoint = "127.0.0.1:50051",
            caFingerprint = forgedFingerprint,
            pairingToken = "token"
        )

        val result = client.enroll(payload, csrPem = "dummy-csr", effectiveNodeId = "worker_node_01")

        assertThat(result).isInstanceOf(EnrollmentResult.Failure::class.java)
        val failure = result as EnrollmentResult.Failure
        assertThat(failure.isSecurityViolation).isTrue()
        assertThat(failure.errorMessage).contains("fingerprint mismatch")
    }

    @Test
    fun pinningTrustManager_validSignedChain_passesVerification() {
        val client = GrpcBootstrapEnrollmentClient()
        val trustManager = client.createPinningTrustManager(validFingerprint)

        val clientCert = KeyEnrollmentUtils.parseX509Certificate(testClientCertPem)
        val caCert = KeyEnrollmentUtils.parseX509Certificate(testCaCertPem)

        val chain: Array<X509Certificate> = arrayOf(clientCert, caCert)
        // Should succeed without throwing CertificateException
        trustManager.checkServerTrusted(chain, "ECDHE_ECDSA")
    }

    @Test
    fun pinningTrustManager_mitmRogueLeafWithAppendedCa_throwsCertificateException() {
        val client = GrpcBootstrapEnrollmentClient()
        val trustManager = client.createPinningTrustManager(validFingerprint)

        val caCert = KeyEnrollmentUtils.parseX509Certificate(testCaCertPem)

        // Generate an attacker self-signed certificate not issued by caCert
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val attackerKeyPair = kpg.generateKeyPair()
        val signer = JcaContentSignerBuilder("SHA256withECDSA").build(attackerKeyPair.private)
        val now = System.currentTimeMillis()
        val certBuilder = JcaX509v3CertificateBuilder(
            X500Name("CN=Attacker Rogue Leaf"),
            BigInteger.valueOf(now),
            Date(now - 60_000),
            Date(now + 3_600_000),
            X500Name("CN=Attacker Rogue Leaf"),
            attackerKeyPair.public
        )
        val attackerCert = JcaX509CertificateConverter().getCertificate(certBuilder.build(signer))

        // MITM attack: Attacker presents [attackerCert, realCaCert]
        val rogueChain: Array<X509Certificate> = arrayOf(attackerCert, caCert)

        val exception = assertThrows(CertificateException::class.java) {
            trustManager.checkServerTrusted(rogueChain, "ECDHE_ECDSA")
        }
        assertThat(exception.message).contains("Invalid certificate signature chain")
    }

    @Test
    fun pinningTrustManager_missingRootCaInChain_throwsCertificateException() {
        val client = GrpcBootstrapEnrollmentClient()
        val trustManager = client.createPinningTrustManager(validFingerprint)

        val clientCert = KeyEnrollmentUtils.parseX509Certificate(testClientCertPem)

        // Presentation without the pinned root CA
        val chain: Array<X509Certificate> = arrayOf(clientCert)

        val exception = assertThrows(CertificateException::class.java) {
            trustManager.checkServerTrusted(chain, "ECDHE_ECDSA")
        }
        assertThat(exception.message).contains("does not contain trusted anchor")
    }

    @Test
    fun pinningTrustManager_leafAsIntermediateCa_throwsCertificateException() {
        val client = GrpcBootstrapEnrollmentClient()
        val trustManager = client.createPinningTrustManager(validFingerprint)

        val caCert = KeyEnrollmentUtils.parseX509Certificate(testCaCertPem)
        val clientCert = KeyEnrollmentUtils.parseX509Certificate(testClientCertPem)
        val clientPrivateKey = KeyEnrollmentUtils.parsePrivateKey(TestCertificateFixtures.clientPrivateKeyPem)

        // Generate a forged server cert signed by clientCert (which has basicConstraints == -1)
        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val serverKeyPair = kpg.generateKeyPair()
        val sigAlg = if (clientPrivateKey.algorithm == "EC") "SHA256withECDSA" else "SHA256withRSA"
        val signer = JcaContentSignerBuilder(sigAlg).build(clientPrivateKey)
        val now = System.currentTimeMillis()
        val certBuilder = JcaX509v3CertificateBuilder(
            X500Name(clientCert.subjectX500Principal.name),
            BigInteger.valueOf(now),
            Date(now - 60_000),
            Date(now + 3_600_000),
            X500Name("CN=Forged Server"),
            serverKeyPair.public
        )
        val forgedServerCert = JcaX509CertificateConverter().getCertificate(certBuilder.build(signer))

        // Rogue chain: [forgedServerCert, clientCert, caCert]
        val rogueChain: Array<X509Certificate> = arrayOf(forgedServerCert, clientCert, caCert)

        val exception = assertThrows(CertificateException::class.java) {
            trustManager.checkServerTrusted(rogueChain, "ECDHE_ECDSA")
        }
        assertThat(exception.message).contains("is not authorized as a CA (basicConstraints < 0)")
    }
}
