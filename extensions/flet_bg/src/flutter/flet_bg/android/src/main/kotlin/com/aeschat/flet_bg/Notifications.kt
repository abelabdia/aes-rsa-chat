package com.aeschat.flet_bg

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat

internal object Notifications {
    /** App blue (#007AFF): tints the status-bar lock and the notification header. */
    private const val BRAND_COLOR = 0xFF007AFF.toInt()
    private var logoBitmap: Bitmap? = null

    /** The app logo (res/drawable-nodpi/aes_logo.png), shown inside notifications. */
    private fun logo(context: Context): Bitmap? {
        if (logoBitmap == null) {
            logoBitmap = BitmapFactory.decodeResource(context.resources, R.drawable.aes_logo)
        }
        return logoBitmap
    }

    const val CHANNEL_SERVICE = "aes_keepalive"
    const val CHANNEL_MESSAGES = "aes_messages"
    const val SERVICE_ID = 1000
    const val MESSAGE_ID = 1001
    const val ALERT_ID = 1002
    const val CHANNEL_REQUESTS = "aes_requests"
    const val REQUEST_ID = 1003

    // Accept / decline buttons of a connection-request notification.
    const val ACTION_REQUEST = "com.aeschat.flet_bg.REQUEST_ACTION"
    const val EXTRA_ACTION = "aes_action"      // "accept" | "decline"
    const val EXTRA_REQUEST = "aes_request"    // conversation id chosen by the Python side

    private fun slotOf(conversation: Int) = ((conversation % 1000) + 1000) % 1000

    // One notification per conversation and per request (same formulas in main.py).
    fun requestId(conversation: Int) = 2000 + slotOf(conversation)
    fun messageId(conversation: Int) = 3000 + slotOf(conversation)

    fun ensureChannels(context: Context) {
        if (Build.VERSION.SDK_INT < 26) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_SERVICE, "Connexion active", NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Garde la connexion chiffrée ouverte en arrière-plan."
                setShowBadge(false)
            }
        )
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_MESSAGES, "Messages", NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Nouveaux messages reçus pendant que l’app est en arrière-plan."
            }
        )
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_REQUESTS, "Demandes de connexion", NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Un appareil demande à démarrer une conversation chiffrée."
            }
        )
    }

    private fun canPost(context: Context): Boolean =
        Build.VERSION.SDK_INT < 33 ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED

    /**
     * "<name> souhaite se connecter" with Accepter / Refuser buttons.
     * Accepter opens the app (the plugin reads the extras from the activity intent);
     * Refuser is a broadcast handled without opening the app.
     */
    fun request(context: Context, requestId: Int, name: String) {
        if (!canPost(context)) return
        val slot = slotOf(requestId)
        val accept = actionIntent(context, "accept", requestId, 10000 + slot)
        val decline = PendingIntent.getBroadcast(
            context, 20000 + slot,
            Intent(ACTION_REQUEST).setPackage(context.packageName)
                .putExtra(EXTRA_ACTION, "decline").putExtra(EXTRA_REQUEST, requestId),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val builder = NotificationCompat.Builder(context, CHANNEL_REQUESTS)
            .setSmallIcon(R.drawable.ic_stat_aes)
            .setColor(BRAND_COLOR)
            .setLargeIcon(logo(context))
            .setContentTitle("$name souhaite se connecter")
            .setContentText("Demande de conversation chiffrée")
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setGroup("aes_request")     // own group: not bundled with the service notification
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setContentIntent(actionIntent(context, "open", requestId, 30000 + slot))
            .addAction(0, "Refuser", decline)
        if (accept != null) builder.addAction(0, "Accepter", accept)
        try {
            NotificationManagerCompat.from(context).notify(requestId(requestId), builder.build())
        } catch (_: SecurityException) {
        }
    }

    fun cancel(context: Context, id: Int) = NotificationManagerCompat.from(context).cancel(id)

    /**
     * Opens the app and hands it [action] for [conversation] (read by the plugin from
     * the activity intent). requestCode keeps the PendingIntents of different
     * conversations apart, since they differ only by their extras.
     */
    private fun actionIntent(
        context: Context, action: String, conversation: Int, requestCode: Int
    ): PendingIntent? {
        val launch = context.packageManager.getLaunchIntentForPackage(context.packageName)
            ?: return null
        launch.addFlags(
            Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP
        )
        launch.putExtra(EXTRA_ACTION, action).putExtra(EXTRA_REQUEST, conversation)
        return PendingIntent.getActivity(
            context, requestCode, launch,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    /** Opens (or brings back) the app when a notification is tapped. */
    private fun openAppIntent(context: Context): PendingIntent? {
        val launch = context.packageManager.getLaunchIntentForPackage(context.packageName)
            ?: return null
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_RESET_TASK_IF_NEEDED)
        return PendingIntent.getActivity(
            context, 0, launch,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
    }

    fun keepAlive(context: Context, title: String, text: String): Notification =
        NotificationCompat.Builder(context, CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_stat_aes)
            .setColor(BRAND_COLOR)
            .setContentTitle(title)
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setGroup("aes_service")
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(openAppIntent(context))
            .build()

    fun message(context: Context, id: Int, title: String, body: String, conversation: Int = -1) {
        if (!canPost(context)) return
        // Lock screen shows only this neutral version; the text appears once unlocked.
        val publicVersion = NotificationCompat.Builder(context, CHANNEL_MESSAGES)
            .setSmallIcon(R.drawable.ic_stat_aes)
            .setColor(BRAND_COLOR)
            .setContentTitle("Secure Chat")
            .setContentText("Nouveau message chiffré")
            .build()
        val notification = NotificationCompat.Builder(context, CHANNEL_MESSAGES)
            .setSmallIcon(R.drawable.ic_stat_aes)
            .setColor(BRAND_COLOR)
            .setLargeIcon(logo(context))
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(NotificationCompat.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setGroup("aes_message")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(publicVersion)
            .setContentIntent(
                if (conversation >= 0)
                    actionIntent(context, "open", conversation, 40000 + slotOf(conversation))
                else openAppIntent(context)
            )
            .build()
        try {
            NotificationManagerCompat.from(context).notify(id, notification)
        } catch (_: SecurityException) {
            // permission revoked meanwhile
        }
    }

    /** Clears every message and request notification, keeping the service one. */
    fun cancelMessages(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        try {
            for (active in manager.activeNotifications) {
                if (active.id != SERVICE_ID) manager.cancel(active.tag, active.id)
            }
        } catch (_: Exception) {
            manager.cancel(MESSAGE_ID)
            manager.cancel(ALERT_ID)
        }
    }
}
