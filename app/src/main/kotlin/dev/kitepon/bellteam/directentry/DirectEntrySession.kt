package dev.kitepon.bellteam.directentry

import android.util.Log
import java.security.PrivateKey
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.toByteString

class TransportError(message: String) : Exception(message)
class ProtocolViolation : Exception()

/** One autofill request = one private WSS session (docs/DESIGN.md). No reconnect, retry or replay. The request carries no query, cookies or seat credentials. */
class DirectEntrySession(record: Record, deviceKey: PrivateKey, services: List<EntryService>, serverKey: ByteArray) {
    private object Closed
    private val inbox = LinkedBlockingQueue<Any>()
    private val http = OkHttpClient.Builder().connectTimeout(4, TimeUnit.SECONDS).pingInterval(0, TimeUnit.SECONDS).build()
    private val client = DirectEntryClient(record.deviceID, deviceKey, serverKey, services)
    private var challenge: String? = null
    private val socket: WebSocket = http.newWebSocket(Request.Builder().url(record.providerURL).build(), object : WebSocketListener() {
        override fun onOpen(webSocket: WebSocket, response: Response) { Log.i("DirectEntry", "socket open") }
        override fun onMessage(webSocket: WebSocket, bytes: ByteString) { inbox.add(bytes.toByteArray()) }
        override fun onMessage(webSocket: WebSocket, text: String) { inbox.add(text.toByteArray()) }
        override fun onClosed(webSocket: WebSocket, code: Int, reason: String) { inbox.add(Closed) }
        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) { Log.i("DirectEntry", "socket failed: " + t.javaClass.simpleName + " http=" + response?.code); inbox.add(Closed) }
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) { inbox.add(Closed) }
    })

    private fun receive(timeoutMs: Long): ByteArray = when (val m = inbox.poll(timeoutMs, TimeUnit.MILLISECONDS)) {
        is ByteArray -> m
        else -> throw TransportError(if (m == null) "timeout" else "closed")
    }

    private fun send(frame: ByteArray) { if (!socket.send(frame.toByteString())) throw TransportError("send") }

    /** Connects, pins the server, proves the device key and returns the nonsecret label of the one pending request. */
    fun list(): String {
        send(client.hello(receive(5000)))
        Log.i("DirectEntry", "proof sent")
        val m = client.open(receive(5000))
        val label = m["label"]; val challenge = m["challenge"]
        if (m["t"] != "list" || label == null || challenge == null) throw ProtocolViolation()
        this.challenge = challenge
        return label
    }

    /** Explicit selection answers the single-use challenge; the credential comes back inside the encrypted session. */
    fun select(): Pair<String, String> {
        val challenge = challenge ?: throw ProtocolViolation()
        send(client.seal(mapOf("t" to "select", "challenge" to challenge)))
        val m = client.open(receive(15000))
        val user = m["user"]; val password = m["password"]
        if (m["t"] != "credential" || user == null || password == null) throw ProtocolViolation()
        return user to password
    }

    /** Challenge, consent or MFA: stop and hand the surface back to the operator. */
    fun human() { try { send(client.seal(mapOf("t" to "human"))) } finally { close() } }

    fun close() { socket.cancel(); http.dispatcher.executorService.shutdown() }
}
