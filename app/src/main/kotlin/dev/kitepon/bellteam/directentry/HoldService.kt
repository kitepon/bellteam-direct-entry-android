package dev.kitepon.bellteam.directentry

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Handler
import android.os.IBinder
import android.os.Looper

/** Keeps this process out of the cached/frozen state while a listed F26 session waits for the operator's pick: a frozen process loses its WSS socket after about 10 s.
 *  shortService fits the need exactly (system limit about 3 min, F26 reservation 120 s) and is stopped by AuthActivity or on its own timer. */
class HoldService : Service() {
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        getSystemService(NotificationManager::class.java).createNotificationChannel(NotificationChannel("hold", getString(R.string.app_name), NotificationManager.IMPORTANCE_LOW))
        val notification = Notification.Builder(this, "hold").setSmallIcon(android.R.drawable.ic_lock_lock).setContentTitle(getString(R.string.waiting)).build()
        startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SHORT_SERVICE)
        Handler(Looper.getMainLooper()).postDelayed({ stopSelf() }, 125_000)
        return START_NOT_STICKY
    }

    override fun onTimeout(startId: Int, fgsType: Int) { stopSelf() }
}
