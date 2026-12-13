package dev.kitepon.bellteam.directentry

import android.content.Context
import androidx.test.platform.app.InstrumentationRegistry
import java.security.KeyPairGenerator
import java.security.Signature
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** On a real Android image: the Keystore device key, the PEM form F26 stores, and the platform X25519/Ed25519 the client relies on. */
class PlatformCryptoTest {
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext

    @Test fun deviceKeySignsAndPemIsSpki() {
        val key = EnrollmentStore(context).deviceKey()
        assertEquals(44, key.public.encoded.size)
        assertTrue(DirectEntryClient.publicKeyPem(key.public).startsWith("-----BEGIN PUBLIC KEY-----\nMCow"))
        val sig = Signature.getInstance("Ed25519").run { initSign(key.private); update("x".toByteArray()); sign() }
        assertTrue(DirectEntryClient.verify(key.public.encoded.copyOfRange(12, 44), "x".toByteArray(), sig))
        assertEquals(key.public.encoded.toList(), EnrollmentStore(context).deviceKey().public.encoded.toList())
    }

    @Test fun x25519AgreementMatches() {
        val a = KeyPairGenerator.getInstance("X25519").generateKeyPair(); val b = KeyPairGenerator.getInstance("X25519").generateKeyPair()
        fun secret(mine: java.security.KeyPair, theirs: java.security.KeyPair) = javax.crypto.KeyAgreement.getInstance("X25519").run { init(mine.private); doPhase(theirs.public, true); generateSecret() }
        assertEquals(secret(a, b).toList(), secret(b, a).toList())
        assertEquals(44, a.public.encoded.size)
    }
}
