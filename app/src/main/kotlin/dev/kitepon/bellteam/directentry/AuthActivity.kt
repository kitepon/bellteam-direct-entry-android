package dev.kitepon.bellteam.directentry

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.service.autofill.Dataset
import android.util.Log
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import java.util.concurrent.Executors

/** The operator's selection of a dataset arrives here. No UI: the tap in the OS autofill list is the selection (docs/DESIGN.md section 5). */
class AuthActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val pending = intent.getStringExtra("token")?.let { Slot.take(it) }
        if (pending == null) { Log.i("DirectEntry", "selection without a pending session"); setResult(RESULT_CANCELED); finish(); return }
        val human = intent.action == "human"
        Executors.newSingleThreadExecutor().execute {
            var result: Intent? = null
            try {
                if (human) pending.session.human() else {
                    Log.i("DirectEntry", "selected; waiting for F26")
                    val (user, password) = pending.session.select()
                    Log.i("DirectEntry", "credential received")
                    pending.session.close()
                    @Suppress("DEPRECATION")
                    val dataset = Dataset.Builder(RemoteViews(packageName, android.R.layout.simple_list_item_1).apply { setTextViewText(android.R.id.text1, pending.label) }).apply {
                        pending.userId?.let { setValue(it, AutofillValue.forText(user)) }
                        setValue(pending.passwordId, AutofillValue.forText(password))
                    }.build()
                    result = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
                }
            } catch (e: Exception) {
                Log.w("DirectEntry", "select failed: " + e.javaClass.simpleName) // class only: no frame or value is ever logged
                pending.session.close()
            }
            stopService(Intent(this, HoldService::class.java))
            runOnUiThread { if (result != null) setResult(RESULT_OK, result) else setResult(RESULT_CANCELED); finish() }
        }
    }
}
