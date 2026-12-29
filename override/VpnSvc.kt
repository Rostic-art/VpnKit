package com.vpnkit.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Base64
import android.widget.Toast
import go.Seq
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray

class VpnSvc : VpnService() {

    companion object {
        @Volatile
        var running = false

        @Volatile
        var lastError = ""

        private var coreInited = false

        private const val EXTRA_CONFIG = "config"

        fun start(ctx: Context, config: String) {
            val intent = Intent(ctx, VpnSvc::class.java).putExtra(EXTRA_CONFIG, config)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(intent) else ctx.startService(intent)
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, VpnSvc::class.java).setAction("stop"))
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private var core: CoreController? = null
    private var config = ""

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null || intent.action == "stop") {
            shutdown()
            return START_NOT_STICKY
        }
        val incoming = intent.getStringExtra(EXTRA_CONFIG)
        if (!incoming.isNullOrEmpty()) config = incoming
        if (config.isEmpty()) {
            fail("нет конфигурации сервера")
            return START_NOT_STICKY
        }
        lastError = ""
        startForegroundCompat()
        if (!running) startVpn()
        return START_STICKY
    }

    private fun startForegroundCompat() {
        val notification = notification()
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(1, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(1, notification)
        }
    }

    private fun startVpn() {
        try {
            val builder = Builder()
            builder.setSession("VPN Kit")
            builder.setMtu(1500)
            builder.addAddress("10.10.10.2", 32)
            builder.addRoute("0.0.0.0", 0)
            builder.addDnsServer("1.1.1.1")
            try {
                builder.addDisallowedApplication(packageName)
            } catch (e: Exception) {
            }
            tun = builder.establish() ?: throw IllegalStateException("VPN не разрешён (establish вернул null)")
            java.io.File(filesDir, "assets").mkdirs()
            if (!coreInited) {
                Seq.setContext(applicationContext)
                val xudpKey = Base64.encodeToString(
                    "0123456789abcdef0123456789abcdef".toByteArray(),
                    Base64.NO_WRAP or Base64.NO_PADDING or Base64.URL_SAFE
                )
                Libv2ray.initCoreEnv(filesDir.absolutePath + "/assets", xudpKey)
                coreInited = true
            }
            core = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun startup(): Long {
                    return 0
                }

                override fun shutdown(): Long {
                    running = false
                    return 0
                }

                override fun onEmitStatus(code: Long, message: String?): Long {
                    if (!message.isNullOrEmpty()) lastError = message
                    return 0
                }
            })
            core!!.startLoop(config, tun!!.fd)
            running = core!!.isRunning
            if (!running) throw IllegalStateException("ядро Xray не запустилось (isRunning=false)")
        } catch (e: Throwable) {
            fail(e.message ?: e.javaClass.simpleName)
        }
    }

    private fun fail(message: String) {
        lastError = message
        running = false
        try {
            Toast.makeText(applicationContext, "VPN: " + message, Toast.LENGTH_LONG).show()
        } catch (e: Throwable) {
        }
        try {
            showErrorNotification(message)
        } catch (e: Throwable) {
        }
        shutdown()
    }

    private fun showErrorNotification(message: String) {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, "vpn") else Notification.Builder(this)
        val n = builder
            .setContentTitle("VPN Kit — ошибка")
            .setContentText(message)
            .setStyle(Notification.BigTextStyle().bigText(message))
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setContentIntent(open)
            .build()
        nm.notify(2, n)
    }

    private fun shutdown() {
        try {
            core?.stopLoop()
        } catch (e: Throwable) {
        }
        core = null
        try {
            tun?.close()
        } catch (e: Throwable) {
        }
        tun = null
        running = false
        try {
            stopForeground(true)
        } catch (e: Throwable) {
        }
        stopSelf()
    }

    override fun onDestroy() {
        shutdown()
        super.onDestroy()
    }

    private fun notification(): Notification {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(NotificationChannel("vpn", "VPN", NotificationManager.IMPORTANCE_LOW))
        }
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val builder = if (Build.VERSION.SDK_INT >= 26) Notification.Builder(this, "vpn") else Notification.Builder(this)
        return builder
            .setContentTitle("VPN Kit")
            .setContentText("Соединение установлено")
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentIntent(open)
            .build()
    }
}
