package com.androgrid.worker.enrollment

import org.json.JSONException
import org.json.JSONObject
import java.net.URI

/**
 * Immutable data structure representing scanned or transferred enrollment credentials.
 *
 * Traces to: [INV-001], [INV-002], [NFR-SEC-001], [REQ-OP-001]
 *
 * @property clusterEndpoint Control plane gRPC or HTTP enrollment host and port (e.g. "192.168.1.100:50051").
 * @property caFingerprint Lowercase hexadecimal SHA-256 fingerprint of the cluster Root CA certificate.
 * @property pairingToken Single-use cryptographic ephemeral token issued by CLI or operator.
 * @property nodeId Optional pre-assigned node identifier.
 * @property expiresAtEpochSeconds Optional token expiration timestamp in Unix epoch seconds.
 * @property directIp Optional direct IPv4 address or hostname bypassing mDNS.
 * @property directPort Optional direct TCP port (1..65535) bypassing mDNS.
 */
data class EnrollmentPayload(
    val clusterEndpoint: String,
    val caFingerprint: String,
    val pairingToken: String,
    val nodeId: String? = null,
    val expiresAtEpochSeconds: Long? = null,
    val directIp: String? = null,
    val directPort: Int? = null
) {
    init {
        require(clusterEndpoint.isNotBlank()) { "cluster_endpoint must not be blank" }
        require(pairingToken.isNotBlank()) { "pairing_token must not be blank" }
        require(caFingerprint.length == 64 && caFingerprint.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) {
            "ca_fingerprint must be a valid 64-character hexadecimal SHA-256 hash"
        }
        if (directPort != null) {
            require(directPort in 1..65535) { "direct_port must be between 1 and 65535 (got $directPort)" }
        }
        if (directIp != null) {
            require(directIp.isNotBlank()) { "direct_ip must not be blank when specified" }
        }
    }

    companion object {
        /**
         * Unified canonical endpoint parser that strips URI schemes (http://, https://, grpc://),
         * path components, query strings, and bracketed IPv6 envelopes.
         *
         * @param raw Raw endpoint string.
         * @param defaultPort Default port if unspecified (defaults to 50051).
         * @return Pair containing validated host/authority string and integer port.
         */
        fun parseEndpointDetails(raw: String, defaultPort: Int = 50051): Pair<String, Int> {
            var trimmed = raw.trim()
            val schemeIndex = trimmed.indexOf("://")
            if (schemeIndex >= 0) {
                trimmed = trimmed.substring(schemeIndex + 3)
            }
            val pathIndex = trimmed.indexOf('/')
            if (pathIndex >= 0) {
                trimmed = trimmed.substring(0, pathIndex)
            }
            val queryIndex = trimmed.indexOf('?')
            if (queryIndex >= 0) {
                trimmed = trimmed.substring(0, queryIndex)
            }
            if (trimmed.startsWith('[')) {
                val closeBracket = trimmed.indexOf(']')
                require(closeBracket > 0) { "Unclosed IPv6 bracket in endpoint: $raw" }
                val host = trimmed.substring(1, closeBracket)
                val remainder = trimmed.substring(closeBracket + 1)
                val port = if (remainder.startsWith(':')) {
                    remainder.removePrefix(":").toIntOrNull()?.takeIf { it in 1..65535 } ?: defaultPort
                } else {
                    defaultPort
                }
                return Pair(host, port)
            }
            if (trimmed.count { it == ':' } > 1) {
                throw IllegalArgumentException("IPv6 endpoint literals must be enclosed in square brackets: $raw")
            }
            val colonIndex = trimmed.lastIndexOf(':')
            return if (colonIndex > 0 && colonIndex < trimmed.length - 1) {
                val possiblePort = trimmed.substring(colonIndex + 1).toIntOrNull()
                if (possiblePort != null && possiblePort in 1..65535) {
                    val host = trimmed.substring(0, colonIndex).removePrefix("[").removeSuffix("]")
                    Pair(host, possiblePort)
                } else {
                    Pair(trimmed.removePrefix("[").removeSuffix("]"), defaultPort)
                }
            } else {
                Pair(trimmed.removePrefix("[").removeSuffix("]"), defaultPort)
            }
        }

        private fun isLocalOnlyEndpointHost(rawHost: String): Boolean {
            val host = rawHost.trim().removeSurrounding("[", "]").lowercase()
            if (host == "localhost" || host == "::1" ||
                host == "::" || host == "0.0.0.0") {
                return true
            }
            val octets = host.split('.')
            return octets.size == 4 &&
                octets.all { part -> part.toIntOrNull()?.let { it in 0..255 } == true } &&
                octets[0].toIntOrNull() == 127
        }
    }

    /**
     * Resolves the canonical host and port from clusterEndpoint, stripping URI schemes and paths.
     *
     * @param defaultPort Default port if unspecified (defaults to 50051).
     * @return Pair containing canonical hostname/IP and integer port.
     */
    fun parseCanonicalEndpoint(defaultPort: Int = 50051): Pair<String, Int> {
        return parseEndpointDetails(clusterEndpoint, defaultPort)
    }

    /**
     * Selects the routable endpoint persisted after enrollment.
     *
     * Traces to: [REQ-OP-001], [INV-002], [NFR-SEC-001]
     */
    fun parseWorkerEndpoint(defaultPort: Int = 50051): Pair<String, Int> {
        val canonical = parseCanonicalEndpoint(defaultPort)
        if (!isLocalOnlyEndpointHost(canonical.first)) {
            return canonical
        }

        require(!directIp.isNullOrBlank() && directPort != null) {
            "A loopback or unspecified cluster endpoint requires a routable direct endpoint"
        }
        val direct = parseEndpoint(defaultPort)
        require(!isLocalOnlyEndpointHost(direct.first)) {
            "The direct endpoint must not be loopback or unspecified"
        }
        return direct
    }

    /**
     * Resolves host and port components, preferring directIp and directPort when present.
     *
     * @param defaultPort Default port if unspecified in endpoint string (defaults to 50051).
     * @return Pair containing the host string and integer port.
     */
    fun parseEndpoint(defaultPort: Int = 50051): Pair<String, Int> {
        if (!directIp.isNullOrBlank() && directPort != null && directPort in 1..65535) {
            return Pair(directIp.trim().removeSurrounding("[", "]"), directPort)
        }
        return parseCanonicalEndpoint(defaultPort)
    }

    /**
     * Resolves the TLS authority (hostname/domain or IP) to be verified during TLS handshake.
     * When clusterEndpoint specifies a hostname authority (e.g. cluster.internal), that hostname
     * must be preserved as the TLS authority even when a direct IP is used for socket routing,
     * preventing certificate Subject Alternative Name (SAN) verification failures.
     *
     * @return Hostname or IP string for TLS SNI and server certificate verification.
     */
    fun resolveTlsAuthority(): String {
        return parseCanonicalEndpoint().first
    }

    /**
     * Checks if this pairing token has passed its expiration deadline.
     *
     * @param currentEpochSeconds Current Unix timestamp in seconds.
     * @return True if expired, false otherwise.
     */
    fun isExpired(currentEpochSeconds: Long = System.currentTimeMillis() / 1000): Boolean {
        val exp = expiresAtEpochSeconds ?: return false
        return currentEpochSeconds > exp
    }

    /**
     * Serializes this payload to a compact JSON string.
     *
     * @return Compact JSON representation matching backend pairing payload specification.
     */
    fun toJson(): String {
        val obj = JSONObject()
        obj.put("cluster_endpoint", clusterEndpoint)
        obj.put("ca_fingerprint", caFingerprint.lowercase())
        obj.put("pairing_token", pairingToken)
        nodeId?.let { obj.put("node_id", it) }
        expiresAtEpochSeconds?.let { obj.put("expires_at_epoch_s", it) }
        directIp?.let { obj.put("direct_ip", it) }
        directPort?.let { obj.put("direct_port", it) }
        return obj.toString()
    }
}

/**
 * Parser transforming QR code string content (JSON or URI) into verified [EnrollmentPayload].
 *
 * Traces to: [INV-001], [INV-002], [NFR-SEC-001], [REQ-OP-001]
 */
object EnrollmentPayloadParser {

    private const val ANDROGRID_SCHEME = "androgrid"
    private const val ENROLL_HOST = "enroll"

    /**
     * Parses raw QR code string into validated [EnrollmentPayload].
     *
     * @param rawContent Scanned text content from QR code.
     * @return Validated [EnrollmentPayload] instance.
     * @throws IllegalArgumentException If payload format is malformed or required fields are missing.
     */
    fun parse(rawContent: String): EnrollmentPayload {
        val trimmed = rawContent.trim()
        require(trimmed.isNotEmpty()) { "QR content must not be empty" }

        return if (trimmed.startsWith("{")) {
            parseJson(trimmed)
        } else if (trimmed.startsWith("$ANDROGRID_SCHEME://", ignoreCase = true)) {
            parseUri(trimmed)
        } else {
            // Attempt JSON fallback first
            try {
                parseJson(trimmed)
            } catch (_: Exception) {
                throw IllegalArgumentException("Unsupported QR code payload format: expected JSON or androgrid:// URI")
            }
        }
    }

    private fun parseJson(jsonStr: String): EnrollmentPayload {
        try {
            val obj = JSONObject(jsonStr)

            val endpoint = obj.optString("cluster_endpoint", "").trim()
            val ca = obj.optString("ca_fingerprint", "").trim().lowercase()
            val token = obj.optString("pairing_token", "").trim()

            require(endpoint.isNotEmpty()) { "cluster_endpoint is required" }
            require(ca.isNotEmpty()) { "ca_fingerprint is required" }
            require(token.isNotEmpty()) { "pairing_token is required" }

            val nodeId = if (obj.has("node_id") && !obj.isNull("node_id")) {
                obj.getString("node_id").trim().takeIf { it.isNotEmpty() }
            } else null

            val expires = if (obj.has("expires_at_epoch_s") && !obj.isNull("expires_at_epoch_s")) {
                obj.getLong("expires_at_epoch_s")
            } else if (obj.has("expires_at_epoch_seconds") && !obj.isNull("expires_at_epoch_seconds")) {
                obj.getLong("expires_at_epoch_seconds")
            } else null

            val directIp = if (obj.has("direct_ip") && !obj.isNull("direct_ip")) {
                val rawIp = obj.getString("direct_ip").trim()
                require(rawIp.isNotEmpty()) { "direct_ip must not be blank when specified in JSON" }
                rawIp
            } else null

            val directPort = if (obj.has("direct_port") && !obj.isNull("direct_port")) {
                val rawPort = try {
                    obj.getInt("direct_port")
                } catch (e: Exception) {
                    throw IllegalArgumentException("Invalid direct_port: must be an integer between 1 and 65535")
                }
                require(rawPort in 1..65535) { "direct_port must be between 1 and 65535 (got $rawPort)" }
                rawPort
            } else null

            return EnrollmentPayload(
                clusterEndpoint = endpoint,
                caFingerprint = ca,
                pairingToken = token,
                nodeId = nodeId,
                expiresAtEpochSeconds = expires,
                directIp = directIp,
                directPort = directPort
            )
        } catch (e: JSONException) {
            throw IllegalArgumentException("Malformed JSON pairing payload: ${e.message}", e)
        }
    }

    private fun parseUri(uriStr: String): EnrollmentPayload {
        try {
            val uri = URI(uriStr)
            require(uri.scheme.equals(ANDROGRID_SCHEME, ignoreCase = true)) {
                "Invalid URI scheme: ${uri.scheme}"
            }

            val queryMap = mutableMapOf<String, String>()
            uri.rawQuery?.split("&")?.forEach { param ->
                val parts = param.split("=", limit = 2)
                if (parts.size == 2) {
                    val key = java.net.URLDecoder.decode(parts[0], "UTF-8")
                    val value = java.net.URLDecoder.decode(parts[1], "UTF-8")
                    queryMap[key] = value
                }
            }

            val endpoint = queryMap["endpoint"] ?: queryMap["cluster_endpoint"] ?: ""
            val token = queryMap["token"] ?: queryMap["pairing_token"] ?: ""
            val ca = (queryMap["ca"] ?: queryMap["ca_fingerprint"] ?: "").lowercase()
            val nodeId = queryMap["node"] ?: queryMap["node_id"]
            val expires = (queryMap["expires"] ?: queryMap["expires_at_epoch_s"])?.toLongOrNull()

            require(endpoint.isNotBlank()) { "URI query must contain endpoint" }
            require(token.isNotBlank()) { "URI query must contain token" }
            require(ca.isNotBlank()) { "URI query must contain ca" }

            val directIp = if (queryMap.containsKey("direct_ip")) {
                val rawIp = queryMap["direct_ip"]?.trim()
                require(!rawIp.isNullOrEmpty()) { "direct_ip must not be blank when specified in URI" }
                rawIp
            } else null

            val directPort = if (queryMap.containsKey("direct_port")) {
                val rawPortStr = queryMap["direct_port"]
                val rawPort = rawPortStr?.toIntOrNull()
                    ?: throw IllegalArgumentException("Invalid direct_port in URI: '$rawPortStr' is not a valid integer")
                require(rawPort in 1..65535) { "direct_port in URI must be between 1 and 65535 (got $rawPort)" }
                rawPort
            } else null

            return EnrollmentPayload(
                clusterEndpoint = endpoint,
                caFingerprint = ca,
                pairingToken = token,
                nodeId = nodeId,
                expiresAtEpochSeconds = expires,
                directIp = directIp,
                directPort = directPort
            )
        } catch (e: Exception) {
            if (e is IllegalArgumentException) throw e
            throw IllegalArgumentException("Malformed enrollment URI: ${e.message}", e)
        }
    }
}
