package dev.kitepon.bellteam.directentry

import android.view.autofill.AutofillId

/** The one pending session, in process memory only. A new request closes the previous one; nothing is persisted. */
object Slot {
    class Pending(val token: String, val session: DirectEntrySession, val label: String, val userId: AutofillId?, val passwordId: AutofillId)

    private var current: Pending? = null

    @Synchronized fun put(p: Pending) { current?.session?.close(); current = p }

    @Synchronized fun take(token: String): Pending? = current?.takeIf { it.token == token }?.also { current = null }

    @Synchronized fun expire(token: String) { take(token)?.session?.close() }
}
