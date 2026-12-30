package com.lazyflow.security.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.lazyflow.security.MainActivity
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.data.SecurityStore
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import kotlin.concurrent.thread

/**
 * Fast, non-blocking Local DNS Shield powered by Android VpnService.
 * Fixes head-of-line stalls with:
 * - Concurrent 8-thread worker pool (no blocking single thread)
 * - In-memory TTL DNS cache (< 0.1 ms repeat lookups)
 * - Tight 650ms per-resolver timeout + instant fallback to 1.1.1.1 / 8.8.8.8
 * - Ping Optimizer choosing the lowest-RTT resolver automatically
 */
class LocalDnsShieldService : VpnService() {
    companion object {
        const val ACTION_STOP = "com.lazyflow.security.STOP_DNS_SHIELD"
        const val CHANNEL_ID = "lazyflow_dns_shield"
        val isRunning = AtomicBoolean(false)
        @Volatile var currentUpstream: String = "1.1.1.1"
        @Volatile var lastLatencyMs: Long = 0L

        val RESOLVERS = listOf(
            "1.1.1.1" to "Cloudflare Fast",
            "8.8.8.8" to "Google Fast",
            "1.1.1.2" to "Cloudflare Security",
            "94.140.14.14" to "AdGuard DNS",
            "9.9.9.9" to "Quad9 Security"
        )

        /**
         * Measures real UDP DNS RTT (ms) to pick the fastest resolver for Ping Optimizer.
         */
        fun benchmarkResolvers(): List<Triple<String, String, Long>> {
            // Minimal valid DNS query for "example.com" A record
            val probe = byteArrayOf(
                0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x07, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
                'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
                0x03, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(),
                0x00, 0x00, 0x01, 0x00, 0x01
            )
            return RESOLVERS.map { (ip, label) ->
                val ms = runCatching {
                    DatagramSocket().use { s ->
                        s.soTimeout = 900
                        val t0 = System.nanoTime()
                        s.send(DatagramPacket(probe, probe.size, InetAddress.getByName(ip), 53))
                        val buf = ByteArray(512)
                        s.receive(DatagramPacket(buf, buf.size))
                        ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    }
                }.getOrDefault(9999L)
                Triple(ip, label, ms)
            }.sortedBy { it.third }
        }
    }

    private data class CacheEntry(val payload: ByteArray, val expiresAtMs: Long)

    private val dnsCache = ConcurrentHashMap<String, CacheEntry>()
    private val pool = Executors.newFixedThreadPool(8)
    private val rotatorIndex = AtomicInteger(0)

    private var vpnInterface: ParcelFileDescriptor? = null
    private var readerThread: Thread? = null
    private val running = AtomicBoolean(false)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopShield()
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(101, buildNotification())
        startShield()
        return START_STICKY
    }

    override fun onDestroy() {
        stopShield()
        super.onDestroy()
    }

    private fun startShield() {
        if (running.getAndSet(true)) return
        isRunning.set(true)

        val builder = Builder()
            .setSession("LazyFlow Local DNS Shield")
            .addAddress("10.77.77.2", 32)
            .addDnsServer("10.77.77.1")
            .addRoute("10.77.77.1", 32)
            .setMtu(1500)
            .setBlocking(true)

        runCatching { builder.addDisallowedApplication(packageName) }
        val bypassStore = SecurityStore(applicationContext)
        for (pkg in bypassStore.getDnsBypassPackages()) {
            if (pkg.isNotBlank() && pkg != packageName) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        vpnInterface = builder.establish() ?: run {
            running.set(false)
            isRunning.set(false)
            stopSelf()
            return
        }

        val store = SecurityStore(applicationContext)
        store.logEvent("DNS Shield active", "Fast cached filtering + failover enabled", "clean")

        readerThread = thread(name = "LazyFlowDnsReader", isDaemon = true) {
            val pfd = vpnInterface ?: return@thread
            val input = FileInputStream(pfd.fileDescriptor)
            val output = FileOutputStream(pfd.fileDescriptor)
            val packet = ByteArray(2048)

            while (running.get()) {
                val len = runCatching { input.read(packet) }.getOrDefault(-1)
                if (len <= 0) break
                val copy = packet.copyOf(len)
                pool.execute { handleIpv4Packet(copy, len, output, store) }
            }
        }
    }

    private fun handleIpv4Packet(buf: ByteArray, len: Int, output: FileOutputStream, store: SecurityStore) {
        if (len < 28) return
        val version = (buf[0].toInt() shr 4) and 0x0F
        if (version != 4) return
        val ihl = (buf[0].toInt() and 0x0F) * 4
        if ((buf[9].toInt() and 0xFF) != 17 || len < ihl + 8) return
        val dstPort = ((buf[ihl + 2].toInt() and 0xFF) shl 8) or (buf[ihl + 3].toInt() and 0xFF)
        if (dstPort != 53) return

        val dnsOffset = ihl + 8
        val dnsLen = len - dnsOffset
        if (dnsLen < 12) return

        val dnsPayload = buf.copyOfRange(dnsOffset, dnsOffset + dnsLen)
        val domain = parseDnsQuestionName(dnsPayload)

        val blocked = if (domain != null && !store.isAllowlisted(domain)) {
            val customHit = if (store.isCustomBlocked(domain)) {
                "Custom" to Pair("LF-USR-0001", "Blocked by your custom domain rule")
            } else null
            customHit ?: run {
                val threat = NativeEngine.checkDnsHost(domain)
                if (threat != null) "Malware" to Pair(threat.ruleId, threat.evidence) else null
            } ?: run {
                val nsfw = if (store.isNsfwBlockEnabled()) NativeEngine.checkNsfwHost(domain) else null
                if (nsfw != null) "NSFW" to Pair(nsfw.ruleId, nsfw.evidence) else null
            } ?: run {
                val adSig = NativeEngine.checkAdOrSponsorHost(domain)
                when (adSig?.ruleId) {
                    "LF-AD-0001" -> if (store.isAdBlockerEnabled()) "Ads" to Pair(adSig.ruleId, adSig.evidence) else null
                    "LF-SPN-0001" -> if (store.isSponsorBlockerEnabled()) "Sponsor" to Pair(adSig.ruleId, adSig.evidence) else null
                    else -> null
                }
            } ?: run {
                val tracker = if (store.isPrivacyEnhancerEnabled() || store.isAutoRejectCookiesEnabled()) {
                    NativeEngine.checkPrivacyTrackerHost(domain)
                } else null
                if (tracker != null) "Tracker" to Pair(tracker.ruleId, tracker.evidence) else null
            }
        } else null

        val responseDns = if (blocked != null && domain != null) {
            val (category, meta) = blocked
            val (ruleId, evidence) = meta
            store.incrementDnsCategoryCount(category)
            store.logDnsBlock(domain, ruleId, evidence)
            store.logEvent("Blocked: $domain", "$category · $ruleId · $evidence", "caution")
            buildNxDomainResponse(dnsPayload)
        } else {
            val qType = if (dnsPayload.size >= 16) {
                val end = dnsPayload.size
                ((dnsPayload[end - 4].toInt() and 0xFF) shl 8) or (dnsPayload[end - 3].toInt() and 0xFF)
            } else 1
            val cacheKey = if (domain != null) "$domain:$qType" else null
            val cached = cacheKey?.let { dnsCache[it] }
            if (cached != null && cached.expiresAtMs > System.currentTimeMillis()) {
                val patched = cached.payload.copyOf()
                // Rewrite transaction ID to match current request
                if (patched.size >= 2) {
                    patched[0] = dnsPayload[0]
                    patched[1] = dnsPayload[1]
                }
                patched
            } else {
                val fresh = forwardDnsQuery(dnsPayload, store) ?: return
                if (cacheKey != null && dnsCache.size < 2000) {
                    dnsCache[cacheKey] = CacheEntry(fresh, System.currentTimeMillis() + 120_000L)
                }
                fresh
            }
        }

        val replyPacket = wrapUdpReply(buf, ihl, responseDns)
        runCatching { synchronized(output) { output.write(replyPacket) } }
    }

    private fun selectUpstreams(store: SecurityStore): List<String> {
        val custom = store.getCustomDns().trim()
        val validCustom = custom.matches(Regex("""^\d{1,3}(\.\d{1,3}){3}$"""))
        val fastest = store.getFastestDns()
        val base = buildList {
            if (validCustom) add(custom)
            if (store.isNsfwBlockEnabled()) {
                add("1.1.1.3")      // Cloudflare Family (SafeSearch + Adult + Malware)
                add("94.140.14.15") // AdGuard Family (SafeSearch + Adult + Ads)
            }
            if (store.isPingOptimizerEnabled()) add(fastest)
            add("1.1.1.1") // Guaranteed fast fallback
            add("8.8.8.8") // Secondary guaranteed fallback
            add("94.140.14.14")
            add("9.9.9.9")
        }.distinct()

        return if (store.isDnsRotatorEnabled() && !store.isPingOptimizerEnabled()) {
            val start = Math.floorMod(rotatorIndex.getAndIncrement(), base.size)
            base.drop(start) + base.take(start)
        } else base
    }

    private val dohEndpoints = listOf(
        "https://1.1.1.1/dns-query" to "Cloudflare DoH",
        "https://dns.adguard-dns.com/dns-query" to "AdGuard DoH",
        "https://dns.quad9.net/dns-query" to "Quad9 DoH"
    )

    private val dotEndpoints = listOf(
        Triple("1.1.1.1", "cloudflare-dns.com", "Cloudflare DoT"),
        Triple("94.140.14.14", "dns.adguard-dns.com", "AdGuard DoT"),
        Triple("9.9.9.9", "dns.quad9.net", "Quad9 DoT")
    )

    private fun forwardDnsQuery(query: ByteArray, store: SecurityStore): ByteArray? {
        val mode = store.getEncryptedDnsMode()
        if (mode == "doh") {
            val urls = if (store.isNsfwBlockEnabled()) {
                listOf("https://1.1.1.3/dns-query" to "Cloudflare Family DoH") + dohEndpoints
            } else dohEndpoints
            for ((url, label) in urls) {
                val t0 = System.nanoTime()
                val resp = forwardDohQuery(url, query)
                if (resp != null) {
                    currentUpstream = label
                    lastLatencyMs = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    return resp
                }
            }
        } else if (mode == "dot") {
            val servers = if (store.isNsfwBlockEnabled()) {
                listOf(Triple("1.1.1.3", "family.cloudflare-dns.com", "Cloudflare Family DoT")) + dotEndpoints
            } else dotEndpoints
            for ((ip, sni, label) in servers) {
                val t0 = System.nanoTime()
                val resp = forwardDotQuery(ip, sni, query)
                if (resp != null) {
                    currentUpstream = label
                    lastLatencyMs = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                    return resp
                }
            }
        }
        // Fast UDP fallback so internet never stalls if encrypted DNS is blocked on a captive Wi-Fi
        for (ip in selectUpstreams(store)) {
            val t0 = System.nanoTime()
            val resp = runCatching {
                DatagramSocket().use { socket ->
                    protect(socket)
                    socket.soTimeout = 650 // Fast failover so browsing never stalls
                    val upstream = InetAddress.getByName(ip)
                    socket.send(DatagramPacket(query, query.size, upstream, 53))
                    val respBuf = ByteArray(1500)
                    val respPacket = DatagramPacket(respBuf, respBuf.size)
                    socket.receive(respPacket)
                    respBuf.copyOf(respPacket.length)
                }
            }.getOrNull()
            if (resp != null) {
                currentUpstream = ip
                lastLatencyMs = ((System.nanoTime() - t0) / 1_000_000L).coerceAtLeast(1L)
                return resp
            }
        }
        return null
    }

    private fun forwardDohQuery(endpoint: String, query: ByteArray): ByteArray? = runCatching {
        val baseFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val conn = (URL(endpoint).openConnection() as HttpsURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 1400
            readTimeout = 1400
            doOutput = true
            setRequestProperty("Content-Type", "application/dns-message")
            setRequestProperty("Accept", "application/dns-message")
            sslSocketFactory = object : SSLSocketFactory() {
                override fun getDefaultCipherSuites() = baseFactory.defaultCipherSuites
                override fun getSupportedCipherSuites() = baseFactory.supportedCipherSuites
                override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean) =
                    baseFactory.createSocket(s, host, port, autoClose).also { protect(it) }
                override fun createSocket(host: String?, port: Int) =
                    baseFactory.createSocket(host, port).also { protect(it) }
                override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int) =
                    baseFactory.createSocket(host, port, localHost, localPort).also { protect(it) }
                override fun createSocket(host: InetAddress?, port: Int) =
                    baseFactory.createSocket(host, port).also { protect(it) }
                override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int) =
                    baseFactory.createSocket(address, port, localAddress, localPort).also { protect(it) }
            }
        }
        try {
            conn.outputStream.use { it.write(query) }
            if (conn.responseCode in 200..299) {
                val bytes = conn.inputStream.use { it.readBytes() }
                if (bytes.size >= 12) bytes else null
            } else null
        } finally {
            conn.disconnect()
        }
    }.getOrNull()

    private fun forwardDotQuery(ip: String, sniHost: String, query: ByteArray): ByteArray? = runCatching {
        val raw = Socket()
        protect(raw)
        raw.connect(InetSocketAddress(ip, 853), 1400)
        raw.soTimeout = 1400
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        val tls = (factory.createSocket(raw, sniHost, 853, true) as SSLSocket)
        tls.use { socket ->
            socket.startHandshake()
            val out = DataOutputStream(socket.outputStream)
            out.writeShort(query.size)
            out.write(query)
            out.flush()
            val inp = DataInputStream(socket.inputStream)
            val respLen = inp.readUnsignedShort()
            if (respLen < 12 || respLen > 4096) return@runCatching null
            val resp = ByteArray(respLen)
            inp.readFully(resp)
            resp
        }
    }.getOrNull()

    private fun buildNxDomainResponse(query: ByteArray): ByteArray {
        val resp = query.copyOf()
        if (resp.size >= 4) {
            resp[2] = ((resp[2].toInt() or 0x80) and 0xFF).toByte()
            resp[3] = (((resp[3].toInt() and 0xF0) or 0x03) and 0xFF).toByte()
        }
        return resp
    }

    private fun wrapUdpReply(req: ByteArray, ihl: Int, dnsResp: ByteArray): ByteArray {
        val totalLen = 20 + 8 + dnsResp.size
        val out = ByteBuffer.allocate(totalLen)
        out.put(0x45.toByte()); out.put(0x00.toByte()); out.putShort(totalLen.toShort())
        out.putShort(0); out.putShort(0); out.put(64.toByte()); out.put(17.toByte())
        out.putShort(0)
        out.put(req, 16, 4); out.put(req, 12, 4)
        out.putShort(10, ipv4Checksum(out.array(), 0, 20))
        out.put(req, ihl + 2, 2); out.put(req, ihl, 2)
        out.putShort((8 + dnsResp.size).toShort()); out.putShort(0)
        out.put(dnsResp)
        return out.array()
    }

    private fun ipv4Checksum(buf: ByteArray, offset: Int, length: Int): Short {
        var sum = 0
        var i = offset
        while (i < offset + length) {
            if (i == offset + 10) { i += 2; continue }
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toShort()
    }

    private fun parseDnsQuestionName(dns: ByteArray): String? {
        var pos = 12
        val labels = mutableListOf<String>()
        var safety = 0
        while (pos < dns.size && safety++ < 64) {
            val labelLen = dns[pos].toInt() and 0xFF
            if (labelLen == 0) break
            if ((labelLen and 0xC0) != 0) return null
            if (pos + 1 + labelLen > dns.size) return null
            labels.add(String(dns, pos + 1, labelLen, Charsets.US_ASCII))
            pos += 1 + labelLen
        }
        return if (labels.isEmpty()) null else labels.joinToString(".").lowercase()
    }

    private fun stopShield() {
        running.set(false)
        isRunning.set(false)
        dnsCache.clear()
        runCatching { vpnInterface?.close() }
        vpnInterface = null
        readerThread?.interrupt()
        readerThread = null
    }

    private fun buildNotification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService(NotificationManager::class.java).createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "LazyFlow DNS Shield", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("LazyFlow DNS Shield")
                .setContentText("Active: $currentUpstream (${lastLatencyMs} ms) · caching on")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openIntent)
                .setOngoing(true)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setContentTitle("LazyFlow DNS Shield")
                .setContentText("Active: $currentUpstream")
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openIntent)
                .setOngoing(true)
                .build()
        }
    }
}
