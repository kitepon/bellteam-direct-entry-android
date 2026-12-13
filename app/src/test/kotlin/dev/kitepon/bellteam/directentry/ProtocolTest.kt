package dev.kitepon.bellteam.directentry

import java.io.File
import java.security.KeyFactory
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class ProtocolTest {
    private fun url(vararg ids: String) = ids.map { EntryService(true, it) }

    @Test fun origins() {
        assertEquals("https://example.test", directEntryOrigin(url("https://example.test:443/a")))
        assertEquals("https://example.test:8443", directEntryOrigin(url("https://Example.TEST:8443/")))
        assertNull(directEntryOrigin(url("http://example.test/")))
        assertNull(directEntryOrigin(url("https://u:p@example.test/")))
        assertNull(directEntryOrigin(url("https://a.test", "https://b.test")))
        assertNull(directEntryOrigin(listOf(EntryService(false, "example.test"))))
        assertNull(directEntryOrigin(url("https://exämple.test/")))
    }

    @Test fun jsonBytesMatchJsonStringify() {
        assertEquals("[\"bt-f26-v1\",\"https://x.test/a\",null]", Json.encode(listOf("bt-f26-v1", "https://x.test/a", null)))
        assertEquals("{\"a\":\"q\\\"\\n\"}", Json.encode(linkedMapOf("a" to "q\"\n")))
        assertEquals(mapOf("t" to "list", "label" to "a/b\u00e9\n"), Json.parseFlat("{ \"t\":\"list\", \"label\":\"a\\/b\\u00e9\\n\" }".toByteArray()))
    }

    @Test fun enrollmentValidation() {
        val pin = Base64.getEncoder().encodeToString(ByteArray(32))
        assertNull(Record("mac-1", pin, "wss://h.test/api/auth-mediation/provider").problem())
        assertEquals("device", Record("Mac 1", pin, "wss://h.test/x").problem())
        assertEquals("pin", Record("mac-1", "AAAA", "wss://h.test/x").problem())
        assertEquals("url", Record("mac-1", pin, "ws://h.test/x").problem())
        assertEquals("url", Record("mac-1", pin, "wss://h.test/x?token=1").problem())
    }

    @Test fun pageReader() {
        fun node(id: String, hints: List<String> = emptyList(), type: String? = null, inputType: Int = 1, scheme: String? = null, domain: String? = null, kids: List<PageNode> = emptyList()) =
            PageNode(id, scheme, domain, hints, type, inputType, true, kids)
        val page = PageReader.read(listOf(node("root", scheme = "https", domain = "Example.test", kids = listOf(node("u", type = "email"), node("p", type = "password")))))!!
        assertEquals(listOf(EntryService(true, "https://Example.test")), page.services)
        assertEquals("u", page.userId); assertEquals("p", page.passwordId)
        assertNull(PageReader.read(listOf(node("only-user", hints = listOf("username")))))
        assertEquals("p2", PageReader.read(listOf(node("p2", inputType = 0x81)))!!.passwordId)
        assertEquals(listOf(EntryService(false, "example.test")), PageReader.read(listOf(node("r", domain = "example.test", kids = listOf(node("p", hints = listOf("password"))))))!!.services)
    }

    /** Drives the client against the real Node F26 server of a BellTeam checkout (BELLTEAM_ROOT); skipped without one. */
    @Test fun interopWithF26() {
        val root = System.getenv("BELLTEAM_ROOT"); assumeTrue("BELLTEAM_ROOT not set", root != null)
        interop("select and release", url("https://example.test/login"), true, "indeterminate")
        interop("wrong origin", url("https://example.test.evil.test/"), false, "target_mismatch")
        interop("domain only", listOf(EntryService(false, "example.test")), false, "unavailable")
        interop("wrong server pin", url("https://example.test/login"), false, "", pin = false)
    }

    private fun interop(name: String, services: List<EntryService>, expectList: Boolean, expectSeat: String, pin: Boolean = true) {
        val script = File("../scripts/interop/server.mjs").absoluteFile
        val node = ProcessBuilder("node", script.path).directory(script.parentFile!!.parentFile!!.parentFile).redirectErrorStream(false).start()
        try {
            val out = node.inputStream.bufferedReader(); val input = node.outputStream
            fun line(): Pair<String, String> { val l = out.readLine() ?: error(name + ": server closed"); return l.substringBefore(' ') to l.substringAfter(' ', "") }
            fun send(frame: ByteArray) { input.write(("frame " + Base64.getEncoder().encodeToString(frame) + "\n").toByteArray()); input.flush() }
            val setup = Json.parseFlat(line().second.toByteArray())
            val seed = Base64.getDecoder().decode(setup["deviceSeed"])
            val deviceKey = KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(byteArrayOf(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20) + seed))
            val devicePub = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(setup["devicePem"]!!.lines().filter { !it.startsWith("-----") && it.isNotBlank() }.joinToString(""))))
            assertEquals(name + ": PEM", setup["devicePem"], DirectEntryClient.publicKeyPem(devicePub))
            val serverKey = if (pin) Base64.getDecoder().decode(setup["serverPub"]) else java.security.KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public.encoded.copyOfRange(12, 44)
            val client = DirectEntryClient("mac-1", deviceKey, serverKey, services)
            val (kind, hello) = line(); assertEquals("frame", kind)
            try { send(client.hello(Base64.getDecoder().decode(hello))) } catch (e: DirectEntryError) {
                assertTrue(name + ": unexpected " + e.kind, !pin && e.kind == DirectEntryError.Kind.SERVER_PIN); return
            }
            assertTrue(name + ": wrong pin accepted", pin)
            var seat = ""
            while (seat.isEmpty()) {
                val (k, v) = line()
                if (k == "seat") seat = v.trim('"') else if (k == "frame") {
                    val m = client.open(Base64.getDecoder().decode(v))
                    when (m["t"]) {
                        "list" -> { assertTrue(name + ": list", expectList && m["label"] == "QA account"); send(client.seal(mapOf("t" to "select", "challenge" to m["challenge"]!!))) }
                        "credential" -> assertTrue(name + ": credential", m["password"] == setup["secret"] && m["user"] == "qa@example.test")
                        else -> error(name + ": unexpected frame")
                    }
                }
            }
            assertEquals(name, expectSeat, seat)
        } finally { node.destroy() }
    }
}
