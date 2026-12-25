package com.vpnkit.app

import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import android.widget.Toast

class MainActivity : Activity() {

    // Пароль входа в интерфейс. Поменяйте при желании.
    private val password = "4563"

    // Ссылка VLESS из server/manage.sh — подставьте свою.
    private val vlessLink =
        "vless://00000000-0000-0000-0000-000000000000@SERVER_IP:443" +
            "?encryption=none&flow=xtls-rprx-vision&security=reality" +
            "&sni=www.cloudflare.com&fp=chrome&pbk=PUBLIC_KEY&sid=SHORT_ID&type=tcp#vpnkit"

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val gate = findViewById<View>(R.id.gate)
        val panel = findViewById<View>(R.id.panel)
        val input = findViewById<EditText>(R.id.password)
        val error = findViewById<TextView>(R.id.error)
        val linkView = findViewById<TextView>(R.id.link)

        findViewById<Button>(R.id.unlock).setOnClickListener {
            if (input.text.toString().trim() == password) {
                gate.visibility = View.GONE
                panel.visibility = View.VISIBLE
                linkView.text = vlessLink
            } else {
                error.text = "Неверный пароль"
                input.setText("")
            }
        }

        findViewById<Button>(R.id.connect).setOnClickListener { openInClient(vlessLink) }
        findViewById<Button>(R.id.copy).setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("vless", vlessLink))
            Toast.makeText(this, "Скопировано", Toast.LENGTH_SHORT).show()
        }
    }

    /** Открывает vless:// в установленном клиенте (v2rayNG, NekoBox, Hiddify…). */
    private fun openInClient(link: String) {
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
        } catch (e: ActivityNotFoundException) {
            Toast.makeText(this, "Установите приложение-клиент", Toast.LENGTH_LONG).show()
        }
    }
}
