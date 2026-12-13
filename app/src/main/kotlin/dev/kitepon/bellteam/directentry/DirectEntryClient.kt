package dev.kitepon.bellteam.directentry

import java.net.URI
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/** F26 provider-side wire protocol (BellTeam auth-mediation, "Boundary: standalone OSS AutoFill client"). Mirrors createProviderClient in src/auth-mediation/direct-entry.mjs frame for frame; scripts/interop drives it against the real server. */
class DirectEntryError(val kind: Kind) : Exception(kind.name) { enum class Kind { FRAME, SERVER_PIN } }

data class EntryService(val isUrl: Boolean, val identifier: String)

private const val LABEL = "bt-f26-v1"
private val SPKI_X25519 = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00)

/** Exact HTTPS origin from URL services: one unambiguous origin or null. Domain-only identifiers prove nothing.
 *  shortcut: non-ASCII hosts are skipped (no punycode), so an internationalised origin stays unavailable; upgrade when a registered target needs one. */
fun directEntryOrigin(services: List<EntryService>): String? {
    if (services.isEmpty() || services.size > 16) return null
    val origins = HashSet<String>()
    for (s in services) {
        if (!s.isUrl || s.identifier.toByteArray().size > 2048) continue
        val u = try { URI(s.identifier) } catch (_: Exception) { continue }
        val host = u.host?.lowercase() ?: continue
        if (u.scheme?.lowercase() != "https" || u.userInfo != null || host.isEmpty() || !host.all { it.code < 128 }) continue
        origins.add("https://" + host + (if (u.port == -1 || u.port == 443) "" else ":" + u.port))
    }
    return if (origins.size == 1) origins.first() else null
}

class DirectEntryClient(
    private val device: String, private val deviceKey: PrivateKey, private val serverKey: ByteArray,
    private val services: List<EntryService>,
    private val ephemeral: KeyPair = KeyPairGenerator.getInstance("X25519").generateKeyPair(),
) {
    private var c2s: ByteArray? = null
    private var s2c: ByteArray? = null
    private var inCount = 0L
    private var outCount = 0L

    /** Verifies the pinned server's hello and returns the proof frame. A wrong pin throws before any key is derived. */
    fun hello(frame: ByteArray): ByteArray {
        val m = try { Json.parseFlat(frame) } catch (_: Exception) { throw DirectEntryError(DirectEntryError.Kind.FRAME) }
        val eph = m["eph"]; val nonce = m["nonce"]; val sig = m["sig"]
        if (m["t"] != "hello" || eph == null || nonce == null || sig == null) throw DirectEntryError(DirectEntryError.Kind.FRAME)
        val b64 = Base64.getDecoder()
        val serverEph: ByteArray; val salt: ByteArray; val signature: ByteArray
        try { serverEph = b64.decode(eph); salt = b64.decode(nonce); signature = b64.decode(sig) } catch (_: IllegalArgumentException) { throw DirectEntryError(DirectEntryError.Kind.FRAME) }
        if (serverEph.size != 32) throw DirectEntryError(DirectEntryError.Kind.FRAME)
        if (!verify(serverKey, bytes(listOf(LABEL, "server", eph, nonce)), signature)) throw DirectEntryError(DirectEntryError.Kind.SERVER_PIN)
        val agreement = KeyAgreement.getInstance("X25519").apply {
            init(ephemeral.private)
            doPhase(KeyFactory.getInstance("X25519").generatePublic(X509EncodedKeySpec(SPKI_X25519 + serverEph)), true)
        }
        val okm = hkdf(agreement.generateSecret(), salt, LABEL.toByteArray(), 64)
        c2s = okm.copyOfRange(0, 32); s2c = okm.copyOfRange(32, 64)
        val clientEph = Base64.getEncoder().encodeToString(ephemeral.public.encoded.copyOfRange(12, 44))
        val signed = Signature.getInstance("Ed25519").run {
            initSign(deviceKey); update(bytes(listOf(LABEL, eph, clientEph, nonce, device, directEntryOrigin(services)))); sign()
        }
        return bytes(linkedMapOf(
            "t" to "proof", "eph" to clientEph, "device" to device,
            "services" to services.map { linkedMapOf("type" to (if (it.isUrl) "url" else "domain"), "identifier" to it.identifier) },
            "sig" to Base64.getEncoder().encodeToString(signed)))
    }

    fun open(frame: ByteArray): Map<String, String> {
        val key = s2c
        if (key == null || frame.size < 17 || frame.size > 16384) throw DirectEntryError(DirectEntryError.Kind.FRAME)
        val iv = iv(inCount++)
        return try { Json.parseFlat(gcm(Cipher.DECRYPT_MODE, key, iv, "s2c", frame)) } catch (_: Exception) { throw DirectEntryError(DirectEntryError.Kind.FRAME) }
    }

    fun seal(value: Map<String, String>): ByteArray {
        val key = c2s ?: throw DirectEntryError(DirectEntryError.Kind.FRAME)
        return gcm(Cipher.ENCRYPT_MODE, key, iv(outCount++), "c2s", bytes(value))
    }

    companion object {
        /** SPKI PEM of the device key, the form the server registration stores as device_key. */
        fun publicKeyPem(key: PublicKey): String =
            "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(key.encoded) + "\n-----END PUBLIC KEY-----\n"

        private fun bytes(value: Any?) = Json.encode(value).toByteArray(Charsets.UTF_8)

        /** Android has no software Ed25519 provider (its KeyFactory only builds Keystore keys), so the pinned server key is checked with BouncyCastle's lightweight API; shortcut: used for this one verify, drop it if the platform adds Ed25519 public-key import. */
        fun verify(rawKey: ByteArray, data: ByteArray, signature: ByteArray) = try {
            Ed25519Signer().run { init(false, Ed25519PublicKeyParameters(rawKey, 0)); update(data, 0, data.size); verifySignature(signature) }
        } catch (_: RuntimeException) { false }

        private fun iv(counter: Long) = ByteBuffer.allocate(12).putLong(4, counter).array()

        private fun gcm(mode: Int, key: ByteArray, iv: ByteArray, aad: String, data: ByteArray): ByteArray =
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv)); updateAAD(aad.toByteArray()); doFinal(data)
            }

        private fun hmac(key: ByteArray, data: ByteArray) = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

        /** RFC 5869 HKDF-SHA256. */
        private fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
            val prk = hmac(salt, ikm)
            var t = ByteArray(0); val out = java.io.ByteArrayOutputStream()
            var i = 1
            while (out.size() < length) { t = hmac(prk, t + info + byteArrayOf(i++.toByte())); out.write(t) }
            return out.toByteArray().copyOf(length)
        }
    }
}
