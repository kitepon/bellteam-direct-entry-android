package dev.kitepon.bellteam.directentry

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec

/** The Ed25519 device key lives in the Android Keystore (non-exportable, never leaves the device) and the operator's one-time Record in app-private preferences. */
class EnrollmentStore(context: Context) {
    class DeviceKey(val private: PrivateKey, val public: PublicKey)

    private val prefs = context.applicationContext.getSharedPreferences("enrollment", Context.MODE_PRIVATE)

    fun load(): Record? = prefs.getString("device", null)?.let { Record(it, prefs.getString("pin", "")!!, prefs.getString("url", "")!!) }

    fun save(record: Record) {
        require(record.problem() == null) { "invalid record" }
        check(prefs.edit().putString("device", record.deviceID).putString("pin", record.serverPin).putString("url", record.providerURL).commit()) { "storage" }
    }

    /** Created on first use and kept; enrolling again never replaces it, so a registered device_key stays valid. */
    fun deviceKey(): DeviceKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (!store.containsAlias(ALIAS)) KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN).setAlgorithmParameterSpec(ECGenParameterSpec("ed25519")).setDigests(KeyProperties.DIGEST_NONE).build())
            generateKeyPair()
        }
        return DeviceKey(store.getKey(ALIAS, null) as PrivateKey, store.getCertificate(ALIAS).publicKey)
    }

    private companion object { const val ALIAS = "directentry-device-key" }
}
