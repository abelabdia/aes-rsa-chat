package com.aeschat.flet_bg

import android.Manifest
import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.PluginRegistry

/**
 * Keeps the chat connection alive while the app is in the background
 * (foreground service) and posts message notifications.
 *
 * Channel "aes_chat/background":
 *   requestNotificationPermission() -> Boolean
 *   startKeepAlive(title, text)      stopKeepAlive()
 *   notify(id, title, body)          cancelNotifications()
 *   notifyRequest(id, name)          cancelNotification(id)
 *   moveTaskToBack() -> Boolean
 * Plugin -> Dart: onAction({action: "accept"|"decline"|"open", request: conversation id})
 * when a request button is pressed or a notification is tapped.
 */
class FletBgPlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware,
    PluginRegistry.RequestPermissionsResultListener, PluginRegistry.NewIntentListener {

    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private var activityBinding: ActivityPluginBinding? = null
    private var pendingPermission: MethodChannel.Result? = null
    private var receiverRegistered = false

    /** "Refuser" button: handled without opening the app. */
    private val actionReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context, intent: Intent) {
            deliverAction(intent)
        }
    }

    override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        context = binding.applicationContext
        Notifications.ensureChannels(context)
        channel = MethodChannel(binding.binaryMessenger, "aes_chat/background")
        channel.setMethodCallHandler(this)
        ContextCompat.registerReceiver(
            context, actionReceiver, IntentFilter(Notifications.ACTION_REQUEST),
            ContextCompat.RECEIVER_NOT_EXPORTED
        )
        receiverRegistered = true
    }

    /** Sends a notification-button press to Dart; returns true if the intent carried one. */
    private fun deliverAction(intent: Intent?): Boolean {
        val action = intent?.getStringExtra(Notifications.EXTRA_ACTION) ?: return false
        val request = intent.getIntExtra(Notifications.EXTRA_REQUEST, -1)
        intent.removeExtra(Notifications.EXTRA_ACTION)       // handle each press once
        intent.removeExtra(Notifications.EXTRA_REQUEST)
        Log.i(TAG, "notification action $action for request $request")
        if (action != "open") Notifications.cancel(context, Notifications.requestId(request))
        channel.invokeMethod("onAction", mapOf("action" to action, "request" to request))
        return true
    }

    override fun onNewIntent(intent: Intent): Boolean = deliverAction(intent)

    override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
        channel.setMethodCallHandler(null)
        if (receiverRegistered) {
            context.unregisterReceiver(actionReceiver)
            receiverRegistered = false
        }
        // The Python side (and its connection) goes away with the engine.
        KeepAliveService.stop(context)
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        Log.i(TAG, "call ${call.method}")
        when (call.method) {
            "requestNotificationPermission" -> requestPermission(result)
            "startKeepAlive" -> result.success(
                KeepAliveService.start(
                    context,
                    call.argument<String>("title") ?: "Secure Chat",
                    call.argument<String>("text") ?: ""
                )
            )
            "stopKeepAlive" -> {
                KeepAliveService.stop(context)
                result.success(true)
            }
            "notify" -> {
                Notifications.message(
                    context,
                    call.argument<Int>("id") ?: Notifications.MESSAGE_ID,
                    call.argument<String>("title") ?: "Secure Chat",
                    call.argument<String>("body") ?: "",
                    call.argument<Int>("conv") ?: -1
                )
                result.success(true)
            }
            "notifyRequest" -> {
                Notifications.request(
                    context,
                    call.argument<Int>("id") ?: 0,
                    call.argument<String>("name") ?: "Un appareil"
                )
                result.success(true)
            }
            "cancelNotification" -> {
                Notifications.cancel(context, call.argument<Int>("id") ?: Notifications.REQUEST_ID)
                result.success(true)
            }
            "cancelNotifications" -> {
                Notifications.cancelMessages(context)
                result.success(true)
            }
            // Back key on the home screen: hide the app like Home does, keeping
            // the activity (finishing it would leave a blank page on reopen).
            "moveTaskToBack" -> result.success(
                activityBinding?.activity?.moveTaskToBack(true) ?: false
            )
            else -> result.notImplemented()
        }
    }

    private fun requestPermission(result: MethodChannel.Result) {
        if (Build.VERSION.SDK_INT < 33 ||
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            result.success(true)
            return
        }
        val activity: Activity? = activityBinding?.activity
        if (activity == null || pendingPermission != null) {
            result.success(false)
            return
        }
        pendingPermission = result
        ActivityCompat.requestPermissions(
            activity, arrayOf(Manifest.permission.POST_NOTIFICATIONS), PERMISSION_REQUEST
        )
    }

    override fun onRequestPermissionsResult(
        requestCode: Int, permissions: Array<out String>, grantResults: IntArray
    ): Boolean {
        if (requestCode != PERMISSION_REQUEST) return false
        val granted = grantResults.isNotEmpty() &&
            grantResults[0] == PackageManager.PERMISSION_GRANTED
        pendingPermission?.success(granted)
        pendingPermission = null
        return true
    }

    override fun onAttachedToActivity(binding: ActivityPluginBinding) {
        activityBinding = binding
        binding.addRequestPermissionsResultListener(this)
        binding.addOnNewIntentListener(this)
        // The activity may have been (re)created by the "Accepter" button itself.
        deliverAction(binding.activity.intent)
    }

    override fun onDetachedFromActivityForConfigChanges() = detachActivity()

    override fun onReattachedToActivityForConfigChanges(binding: ActivityPluginBinding) =
        onAttachedToActivity(binding)

    override fun onDetachedFromActivity() = detachActivity()

    private fun detachActivity() {
        activityBinding?.removeRequestPermissionsResultListener(this)
        activityBinding?.removeOnNewIntentListener(this)
        activityBinding = null
    }

    companion object {
        private const val PERMISSION_REQUEST = 0xAE5
        const val TAG = "flet_bg"
    }
}
