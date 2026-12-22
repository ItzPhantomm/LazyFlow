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
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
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
            NativeEngine.checkDnsHost(domain)
                ?: if (store.isNsfwBlockEnabled()) NativeEngine.checkNsfwHost(domain) else null
                ?: run {
                    val adSig = NativeEngine.checkAdOrSponsorHost(domain)
                    when (adSig?.ruleId) {
                        "LF-AD-0001" -> if (store.isAdBlockerEnabled()) adSig else null
                        "LF-SPN-0001" -> if (store.isSponsorBlockerEnabled()) adSig else null
                        else -> null
                    }
                }
                ?: if (store.isPrivacyEnhancerEnabled() || store.isAutoRejectCookiesEnabled()) {
                    NativeEngine.checkPrivacyTrackerHost(domain)
                } else null
        } else null

        val responseDns = if (blocked != null && domain != null) {
            store.logDnsBlock(domain, blocked.ruleId, blocked.evidence)
            store.logEvent("Blocked: $domain", "${blocked.ruleId} · ${blocked.evidence}", "caution")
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

    private fun forwardDnsQuery(query: ByteArray, store: SecurityStore): ByteArray? {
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
