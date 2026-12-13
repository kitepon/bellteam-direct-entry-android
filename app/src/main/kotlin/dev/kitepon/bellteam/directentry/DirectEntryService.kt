package dev.kitepon.bellteam.directentry

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.util.Log
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.Executors

/** F26 direct-entry receiver (docs/DESIGN.md). Shows one nonsecret label for the one pending request; the credential only ever travels inside the Dataset handed to the OS by AuthActivity. */
class DirectEntryService : AutofillService() {
    private val worker = Executors.newSingleThreadExecutor()

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        worker.execute {
            val response = try { respond(request) } catch (e: Exception) {
                Log.w("DirectEntry", "fill failed: " + e.javaClass.simpleName) // class only: frames and values never reach a log
                null
            }
            callback.onSuccess(response)
        }
    }

    private fun respond(request: FillRequest): FillResponse? {
        val store = EnrollmentStore(this)
        val record = store.load() ?: return stage("not enrolled")
        val structure = request.fillContexts.last().structure
        val roots = (0 until structure.windowNodeCount).map { adapt(structure.getWindowNodeAt(it).rootViewNode) }
        val page = PageReader.read(roots) ?: return stage("no password field")
        // A frozen process loses its socket within about 10 s of the fill response, so hold it until the operator picks or F26 expires.
        startForegroundService(Intent(this, HoldService::class.java))
        val key = store.deviceKey()
        val session = DirectEntrySession(record, key.private, page.services, Base64.getDecoder().decode(record.serverPin))
        stage("listing for " + (directEntryOrigin(page.services) ?: "no https origin"))
        val label = try { session.list() } catch (e: Exception) { session.close(); stopService(Intent(this, HoldService::class.java)); throw e }
        val token = ByteArray(16).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val passwordId = page.passwordId as AutofillId; val userId = page.userId as AutofillId?
        Log.i("DirectEntry", "listed; offering datasets")
        Slot.put(Slot.Pending(token, session, label, userId, passwordId))
        // F26 reservation lasts 120 s; a session nobody picked is closed shortly after.
        Handler(Looper.getMainLooper()).postDelayed({ Slot.expire(token) }, 125_000)
        return FillResponse.Builder()
            .addDataset(dataset(label, token, "select", 0, userId, passwordId))
            .addDataset(dataset(getString(R.string.human), token, "human", 1, userId, passwordId))
            .build()
    }

    /** Stage names and the origin only: never a frame, label or value. */
    private fun stage(text: String): FillResponse? { Log.i("DirectEntry", text); return null }

    @Suppress("DEPRECATION") // the RemoteViews builder is the one that works on every supported API without per-field Presentations
    private fun dataset(text: String, token: String, action: String, code: Int, userId: AutofillId?, passwordId: AutofillId): Dataset {
        val intent = Intent(this, AuthActivity::class.java).setAction(action).putExtra("token", token)
        // Mutable: the framework adds its own extras to an autofill authentication intent.
        val pending = PendingIntent.getActivity(this, code, intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE)
        val view = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply { setTextViewText(android.R.id.text1, text) }
        return Dataset.Builder(view).apply {
            setValue(passwordId, null); userId?.let { setValue(it, null) }
            setAuthentication(pending.intentSender)
        }.build()
    }

    private fun adapt(n: AssistStructure.ViewNode): PageNode = PageNode(
        id = n.autofillId, scheme = n.webScheme, domain = n.webDomain, hints = n.autofillHints?.toList() ?: emptyList(),
        htmlType = n.htmlInfo?.attributes?.firstOrNull { it.first == "type" }?.second?.lowercase(), inputType = n.inputType,
        isText = n.autofillId != null && n.autofillType == android.view.View.AUTOFILL_TYPE_TEXT,
        children = (0 until n.childCount).map { adapt(n.getChildAt(it)) })

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) { callback.onSuccess() }
}
