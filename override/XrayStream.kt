package com.vpnkit.app

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

object XrayStream {

    fun network(p: Map<String, String>): String {
        val n = (p["type"] ?: p["net"] ?: "tcp").lowercase(Locale.US)
        return when (n) {
            "splithttp" -> "xhttp"
            "h2" -> "http"
            else -> n
        }
    }

    fun security(p: Map<String, String>, defaultTls: Boolean): String {
        val s = (p["security"] ?: if (defaultTls) "tls" else "none").lowercase(Locale.US)
        return s.ifEmpty { "none" }
    }

    fun build(p: Map<String, String>, net: String, sec: String): JSONObject {
        val st = JSONObject()
        st.put("network", net)
        st.put("security", sec)
        when (net) {
            "ws" -> {
                val ws = JSONObject()
                ws.put("path", p["path"] ?: "/")
                val host = p["host"] ?: ""
                if (host.isNotEmpty()) ws.put("headers", JSONObject().put("Host", host))
                st.put("wsSettings", ws)
            }
            "grpc" -> {
                val g = JSONObject()
                g.put("serviceName", p["serviceName"] ?: p["path"]?.trim('/') ?: "")
                st.put("grpcSettings", g)
            }
            "http" -> {
                val h = JSONObject()
                h.put("path", p["path"] ?: "/")
                val host = p["host"] ?: ""
                if (host.isNotEmpty()) h.put("host", JSONArray(host.split(",").map { it.trim() }))
                st.put("httpSettings", h)
            }
            "xhttp" -> {
                val x = JSONObject()
                x.put("path", p["path"] ?: "/")
                val host = p["host"] ?: ""
                if (host.isNotEmpty()) x.put("host", host)
                val mode = p["mode"] ?: ""
                if (mode.isNotEmpty()) x.put("mode", mode)
                st.put("xhttpSettings", x)
            }
            "tcp" -> {
                if ((p["headerType"] ?: "") == "http") {
                    val names = (p["host"] ?: "").split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    val paths = (p["path"] ?: "/").split(",").map { it.trim() }.filter { it.isNotEmpty() }
                    val request = JSONObject()
                    request.put("version", "1.1")
                    request.put("method", "GET")
                    request.put("path", JSONArray(if (paths.isEmpty()) listOf("/") else paths))
                    if (names.isNotEmpty()) request.put("headers", JSONObject().put("Host", JSONArray(names)))
                    val tcp = JSONObject()
                    tcp.put("header", JSONObject().put("type", "http").put("request", request))
                    st.put("tcpSettings", tcp)
                }
            }
        }
        when (sec) {
            "tls" -> {
                val tls = JSONObject()
                val sni = p["sni"] ?: p["peer"] ?: p["host"] ?: ""
                if (sni.isNotEmpty()) tls.put("serverName", sni)
                tls.put("allowInsecure", p["allowInsecure"] == "1" || p["insecure"] == "1" || p["allowInsecure"] == "true")
                val fp = p["fp"] ?: ""
                if (fp.isNotEmpty()) tls.put("fingerprint", fp)
                val alpn = p["alpn"] ?: ""
                if (alpn.isNotEmpty()) tls.put("alpn", JSONArray(alpn.split(",").map { it.trim() }))
                st.put("tlsSettings", tls)
            }
            "reality" -> {
                val r = JSONObject()
                r.put("serverName", p["sni"] ?: p["host"] ?: "")
                r.put("fingerprint", (p["fp"] ?: "").ifEmpty { "chrome" })
                r.put("publicKey", p["pbk"] ?: "")
                r.put("shortId", p["sid"] ?: "")
                r.put("spiderX", (p["spx"] ?: "").ifEmpty { "/" })
                st.put("realitySettings", r)
            }
        }
        return st
    }
}
