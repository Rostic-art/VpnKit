package com.vpnkit.app

import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

object XrayConfig {

    const val SOCKS_PORT = 10808

    private const val TUN =
        "{\"tag\":\"tun-in\",\"protocol\":\"tun\",\"settings\":{\"name\":\"xray0\",\"MTU\":1500},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"]}}"

    fun build(server: Server): String {
        val root = JSONObject()
        root.put("log", JSONObject().put("loglevel", "warning"))
        val inbounds = JSONArray()
        inbounds.put(JSONObject(TUN))
        val socks = JSONObject()
        socks.put("tag", "socks-in")
        socks.put("listen", "127.0.0.1")
        socks.put("port", SOCKS_PORT)
        socks.put("protocol", "socks")
        socks.put("settings", JSONObject().put("auth", "noauth").put("udp", true))
        inbounds.put(socks)
        root.put("inbounds", inbounds)
        root.put("outbounds", JSONArray().put(outbound(server)))
        return root.toString()
    }

    private fun outbound(s: Server): JSONObject = when (s.protocol) {
        "vless" -> vless(s)
        "trojan" -> trojan(s)
        "vmess" -> vmess(s)
        "ss" -> shadowsocks(s)
        "xray" -> flatten(JSONObject(s.raw))
        else -> throw IllegalArgumentException("протокол ${s.protocol} не поддерживается")
    }

    private fun linkParts(link: String): Pair<String, Map<String, String>> {
        val body = link.substringAfter("://")
        val noFrag = body.substringBefore('#')
        val q = noFrag.indexOf('?')
        val main = if (q >= 0) noFrag.substring(0, q) else noFrag
        val query = if (q >= 0) noFrag.substring(q + 1) else ""
        val at = main.lastIndexOf('@')
        val userinfo = if (at >= 0) main.substring(0, at) else ""
        return Subscription.decodeName(userinfo) to Subscription.parseQuery(query)
    }

    private fun vless(s: Server): JSONObject {
        val (id, p) = linkParts(s.raw)
        val net = XrayStream.network(p)
        val sec = XrayStream.security(p, false)
        val set = JSONObject()
        set.put("address", s.address)
        set.put("port", s.port)
        set.put("id", id)
        set.put("encryption", p["encryption"] ?: "none")
        val flow = p["flow"] ?: ""
        if (flow.isNotEmpty() && net == "tcp" && sec != "none") set.put("flow", flow)
        set.put("level", 0)
        return JSONObject()
            .put("protocol", "vless")
            .put("settings", set)
            .put("streamSettings", XrayStream.build(p, net, sec))
    }

    private fun trojan(s: Server): JSONObject {
        val (pw, p) = linkParts(s.raw)
        val net = XrayStream.network(p)
        val sec = XrayStream.security(p, true)
        val set = JSONObject()
        set.put("address", s.address)
        set.put("port", s.port)
        set.put("password", pw)
        set.put("level", 0)
        return JSONObject()
            .put("protocol", "trojan")
            .put("settings", set)
            .put("streamSettings", XrayStream.build(p, net, sec))
    }

    private fun vmess(s: Server): JSONObject {
        val j = JSONObject(Subscription.decodeBase64(s.raw.substringAfter("://")) ?: "{}")
        val p = HashMap<String, String>()
        p["type"] = j.optString("net", "tcp").ifEmpty { "tcp" }
        p["headerType"] = j.optString("type", "")
        p["host"] = j.optString("host", "")
        p["path"] = j.optString("path", "")
        val tls = j.optString("tls", "")
        p["security"] = if (tls == "tls" || tls == "reality") tls else "none"
        p["sni"] = j.optString("sni", "")
        p["fp"] = j.optString("fp", "")
        p["alpn"] = j.optString("alpn", "")
        p["serviceName"] = j.optString("path", "")
        val net = XrayStream.network(p)
        val sec = XrayStream.security(p, false)
        val set = JSONObject()
        set.put("address", s.address)
        set.put("port", s.port)
        set.put("id", j.optString("id", ""))
        set.put("security", j.optString("scy", "auto").ifEmpty { "auto" })
        set.put("level", 0)
        return JSONObject()
            .put("protocol", "vmess")
            .put("settings", set)
            .put("streamSettings", XrayStream.build(p, net, sec))
    }

    private fun shadowsocks(s: Server): JSONObject {
        var body = s.raw.substringAfter("://").substringBefore('#').substringBefore('?')
        val at = body.lastIndexOf('@')
        var userinfo: String
        if (at >= 0) {
            userinfo = body.substring(0, at)
        } else {
            val dec = Subscription.decodeBase64(body) ?: ""
            val a = dec.lastIndexOf('@')
            userinfo = if (a >= 0) dec.substring(0, a) else dec
        }
        if (!userinfo.contains(":")) {
            userinfo = Subscription.decodeBase64(userinfo) ?: userinfo
        }
        val set = JSONObject()
        set.put("address", s.address)
        set.put("port", s.port)
        set.put("method", userinfo.substringBefore(":"))
        set.put("password", userinfo.substringAfter(":", ""))
        set.put("level", 0)
        return JSONObject()
            .put("protocol", "shadowsocks")
            .put("settings", set)
    }

    /** outbound из JSON-подписки: старый формат vnext/servers переводим в плоский settings. */
    private fun flatten(raw: JSONObject): JSONObject {
        val out = JSONObject(raw.toString())
        val st = out.optJSONObject("settings") ?: return out
        val flat = JSONObject()
        val vnext = st.optJSONArray("vnext")
        val servers = st.optJSONArray("servers")
        if (vnext != null && vnext.length() > 0) {
            val v = vnext.optJSONObject(0) ?: return out
            val u = v.optJSONArray("users")?.optJSONObject(0) ?: return out
            flat.put("address", v.optString("address"))
            flat.put("port", v.optInt("port", 0))
            flat.put("id", u.optString("id"))
            if (out.optString("protocol").lowercase(Locale.US) == "vless") {
                flat.put("encryption", u.optString("encryption", "none"))
                val f = u.optString("flow", "")
                if (f.isNotEmpty()) flat.put("flow", f)
            } else {
                flat.put("security", u.optString("security", "auto"))
            }
            flat.put("level", 0)
        } else if (servers != null && servers.length() > 0) {
            val v = servers.optJSONObject(0) ?: return out
            flat.put("address", v.optString("address"))
            flat.put("port", v.optInt("port", 0))
            val pw = v.optString("password", "")
            if (pw.isNotEmpty()) flat.put("password", pw)
            val m = v.optString("method", "")
            if (m.isNotEmpty()) flat.put("method", m)
            flat.put("level", 0)
        } else {
            return out
        }
        out.put("settings", flat)
        return out
    }
}
