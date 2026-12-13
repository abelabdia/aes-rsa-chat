package com.aeschat.flet_bg

import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.util.Log
import androidx.core.app.NotificationManagerCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/**
 * Foreground service: while it runs, Android keeps the app process (and the
 * Python networking thread with its TCP connection) alive in the background.
 * Android requires a visible, ongoing notification for it.
 */
class KeepAliveService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val title = intent?.getStringExtra(EXTRA_TITLE) ?: "Secure Chat"
        val text = intent?.getStringExtra(EXTRA_TEXT) ?: ""
        val notification = Notifications.keepAlive(this, title, text)
        val type = if (Build.VERSION.SDK_INT >= 34)
            ServiceInfo.FOREGROUND_SERVICE_TYPE_REMOTE_MESSAGING else 0
        try {
            ServiceCompat.startForeground(this, Notifications.SERVICE_ID, notification, type)
            running = true
            Log.i(FletBgPlugin.TAG, "service in foreground")
        } catch (e: Exception) {
            Log.w(FletBgPlugin.TAG, "startForeground failed", e)
            // e.g. not allowed to start from the background: give up quietly
            stopSelf()
        }
        return START_NOT_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // App swiped away from recents: the UI and Python session are gone.
        stopSelf()
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        running = false
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    companion object {
        private const val EXTRA_TITLE = "title"
        private const val EXTRA_TEXT = "text"

        @Volatile
        var running = false
            private set

        /**
         * Starts the service, or only refreshes its notification when it already
         * runs (Android 12+ forbids starting a foreground service from the background).
         * Returns false if the service could not be started.
         */
        fun start(context: Context, title: String, text: String): Boolean {
            if (running) {
                try {
                    NotificationManagerCompat.from(context).notify(
                        Notifications.SERVICE_ID, Notifications.keepAlive(context, title, text)
                    )
                } catch (_: SecurityException) {
                }
                return true
            }
            val intent = Intent(context, KeepAliveService::class.java)
                .putExtra(EXTRA_TITLE, title)
                .putExtra(EXTRA_TEXT, text)
            return try {
                ContextCompat.startForegroundService(context, intent)
                true
            } catch (e: IllegalStateException) {
                Log.w(FletBgPlugin.TAG, "startForegroundService refused", e)
                false
            }
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, KeepAliveService::class.java))
        }
    }
}
