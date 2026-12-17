package com.farfarfun.funclash

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import org.json.JSONObject
import java.util.concurrent.Executors

internal object ServiceState {
    private val waiting = mutableListOf<(String?) -> Unit>()
    private var active: LocalVpn? = null
    private var link: String? = null
    private var key: ByteArray? = null
    private val main = Handler(Looper.getMainLooper())
    private val timeout = Runnable { if (active == null) finish(null) }

    fun connect(context: Context, secret: ByteArray, reply: (String?) -> Unit) {
        link?.let { reply(it); return }
        waiting.add(reply)
        if (key != null || active != null) return
        key = secret
        main.postDelayed(timeout, 20000)
        try {
            context.startForegroundService(Intent(context, LocalVpn::class.java))
        } catch (_: Exception) {
            finish(null)
        }
    }

    fun attach(service: LocalVpn): ByteArray? {
        if (active != null) return null
        val secret = key ?: return null
        active = service
        return secret
    }

    fun ready(service: LocalVpn, value: String) {
        if (active === service) finish(value)
    }

    fun detach(service: LocalVpn): Boolean {
        if (active !== service) return false
        active = null
        finish(null)
        return true
    }

    private fun finish(value: String?) {
        link = value
        main.removeCallbacks(timeout)
        key = null
        val callbacks = waiting.toList()
        waiting.clear()
        callbacks.forEach { it(value) }
    }
}

class LocalVpn : VpnService() {
    companion object {
        private val worker = Executors.newSingleThreadExecutor()
        init { System.loadLibrary("funclash_android") }
    }
    private external fun runHost(path: String, key: ByteArray)
    private external fun stopHost()
    private val main = Handler(Looper.getMainLooper())
    @Volatile private var closing = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == "end") {
            shutdown()
            return START_NOT_STICKY
        }
        val key = ServiceState.attach(this) ?: return START_NOT_STICKY
        closing = false
        val channel = "local_service"
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(channel, "FunClash", NotificationManager.IMPORTANCE_LOW)
        )
        val end = PendingIntent.getService(this, 1, Intent(this, LocalVpn::class.java).setAction("end"),
            PendingIntent.FLAG_IMMUTABLE)
        val show = PendingIntent.getActivity(this, 2, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        startForeground(14, Notification.Builder(this, channel)
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setContentTitle("FunClash").setContentIntent(show).setOngoing(true)
            .addAction(Notification.Action.Builder(null as android.graphics.drawable.Icon?, getString(android.R.string.cancel), end).build())
            .build())
        worker.execute {
            try {
                if (!closing) runHost(noBackupFilesDir.resolve("service").absolutePath, key)
            } finally {
                main.post {
                    if (ServiceState.detach(this)) stopSelf()
                }
            }
        }
        return START_NOT_STICKY
    }

    fun onReady(value: String) {
        main.post {
            if (closing) stopHost() else ServiceState.ready(this, value)
        }
    }

    fun establishTunnel(settings: String): Int {
        if (closing || prepare(this) != null) return -1
        return try {
            val config = JSONObject(settings)
            val builder = Builder().setSession("FunClash").setMtu(config.getInt("mtu"))
                .addDisallowedApplication(packageName)
                .addDnsServer("1.1.1.1")
            for (key in listOf("addresses", "routes")) {
                val entries = config.getJSONArray(key)
                for (i in 0 until entries.length()) {
                    val (address, prefix) = entries.getString(i).split('/')
                    if (key == "addresses") builder.addAddress(address, prefix.toInt())
                    else builder.addRoute(address, prefix.toInt())
                }
            }
            builder.establish()?.detachFd() ?: -1
        } catch (_: Exception) {
            -1
        }
    }

    override fun onRevoke() {
        closing = true
        main.post { shutdown() }
    }

    private fun shutdown() {
        closing = true
        if (ServiceState.detach(this)) stopHost()
        stopSelf()
    }

    override fun onDestroy() {
        closing = true
        if (ServiceState.detach(this)) stopHost()
        super.onDestroy()
    }
}
