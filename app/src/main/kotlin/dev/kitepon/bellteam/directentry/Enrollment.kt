package dev.kitepon.bellteam.directentry

import java.net.URI
import java.util.Base64

/** What the operator enters once. deviceID is the opaque id Sakura registered; serverPin is F26's raw 32-byte Ed25519 public key (base64); providerURL the private ingress. */
data class Record(val deviceID: String, val serverPin: String, val providerURL: String) {
    /** null when valid, else why not; nothing invalid is ever stored. */
    fun problem(): String? {
        if (!Regex("^[a-z0-9._-]{1,64}$").matches(deviceID)) return "device"
        if (try { Base64.getDecoder().decode(serverPin).size } catch (_: IllegalArgumentException) { -1 } != 32) return "pin"
        val u = try { URI(providerURL) } catch (_: Exception) { return "url" }
        return if (u.scheme == "wss" && !u.host.isNullOrEmpty() && u.query == null && u.userInfo == null) null else "url"
    }
}
