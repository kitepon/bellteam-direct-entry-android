package dev.kitepon.bellteam.directentry

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

/** One-time enrollment: shows the device public key PEM Sakura registers as device_key, takes device id, F26 pin and ingress URL. Extras device/pin/url only prefill the fields; saving needs a tap. */
class EnrollmentActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = EnrollmentStore(this)
        val saved = store.load()
        fun field(hint: String, extra: String, value: String?) = EditText(this).apply {
            this.hint = hint; setSingleLine(); setText(intent.getStringExtra(extra) ?: value ?: ""); contentDescription = hint
        }
        val key = TextView(this).apply { text = DirectEntryClient.publicKeyPem(store.deviceKey().public); setTextIsSelectable(true); typeface = android.graphics.Typeface.MONOSPACE; textSize = 11f }
        val device = field(getString(R.string.device_hint), "device", saved?.deviceID)
        val pin = field(getString(R.string.pin_hint), "pin", saved?.serverPin)
        val url = field("wss://…/api/auth-mediation/provider", "url", saved?.providerURL)
        val message = TextView(this)
        val save = Button(this).apply {
            text = getString(R.string.save)
            setOnClickListener {
                val record = Record(device.text.toString().trim(), pin.text.toString().trim(), url.text.toString().trim())
                message.text = if (record.problem() == null) { store.save(record); getString(R.string.saved) } else getString(R.string.invalid)
            }
        }
        val enable = Button(this).apply {
            text = getString(R.string.enable)
            setOnClickListener { startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:" + packageName))) }
        }
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL; setPadding(48, 96, 48, 48)
            for (v in listOf(key, device, pin, url, save, enable, message)) addView(v, ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT)
        }
        setContentView(ScrollView(this).apply { addView(column) })
    }
}
