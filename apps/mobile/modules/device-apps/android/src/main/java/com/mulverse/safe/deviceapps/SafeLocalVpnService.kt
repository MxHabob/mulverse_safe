package com.mulverse.safe.deviceapps

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.LinkedHashMap
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

class SafeLocalVpnService : VpnService() {
  companion object {
    const val ACTION_START = "com.mulverse.safe.deviceapps.VPN_START"
    const val ACTION_STOP = "com.mulverse.safe.deviceapps.VPN_STOP"

    private const val CHANNEL_ID = "mulverse_safe_dns_shield"
    private const val NOTIFICATION_ID = 9401
    private const val MAX_CACHE_ENTRIES = 512
    private const val MIN_TTL_SECS = 30L
    private const val MAX_TTL_SECS = 300L
    private const val DEFAULT_TTL_SECS = 60L

    val isRunning = AtomicBoolean(false)
    val inspectedCount = AtomicLong(0)
    val blockedCount = AtomicLong(0)
    val cacheHitsCount = AtomicLong(0)

    @Volatile
    var lastBlockedDomain: String? = null

    private val blockedDomains = ConcurrentHashMap.newKeySet<String>().apply {
      add("doubleclick.net")
      add("pagead2.googlesyndication.com")
      add("app-measurement.com")
      add("login-verify-update.com")
      add("secure-bank-alert.com")
    }

    fun updateBlocklist(domainsJson: String) {
      try {
        val arr = JSONArray(domainsJson)
        for (i in 0 until arr.length()) {
          val domain = arr.optString(i).trim().lowercase()
          if (domain.isNotEmpty()) blockedDomains.add(domain)
        }
      } catch (_: Exception) {
      }
    }

    fun isDomainBlocked(domain: String): Boolean {
      val clean = domain.trim().lowercase().trimEnd('.')
      if (clean.isEmpty()) return false
      if (blockedDomains.contains(clean)) return true
      var idx = clean.indexOf('.')
      while (idx != -1 && idx + 1 < clean.length) {
        val parent = clean.substring(idx + 1)
        if (blockedDomains.contains(parent)) return true
        idx = clean.indexOf('.', idx + 1)
      }
      return false
    }
  }

  private data class DnsQuestion(val domain: String, val qtype: Int, val qclass: Int) {
    fun cacheKey(): String = "${domain.lowercase().trimEnd('.')}:$qtype:$qclass"
  }

  private data class CachedDnsEntry(val responsePayload: ByteArray, val expiresAtMs: Long)

  private val dnsCacheLock = Any()
  private val dnsCache = object : LinkedHashMap<String, CachedDnsEntry>(MAX_CACHE_ENTRIES, 0.75f, true) {
    override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, CachedDnsEntry>?): Boolean {
      return size > MAX_CACHE_ENTRIES
    }
  }

  private val tunWriteLock = Any()
  private var tunInterface: ParcelFileDescriptor? = null
  private var workerThread: Thread? = null
  private var dnsExecutor: ThreadPoolExecutor? = null

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == ACTION_STOP) {
      stopTunnel()
      stopSelf()
      return START_NOT_STICKY
    }
    startTunnel()
    return START_STICKY
  }

  override fun onRevoke() {
    stopTunnel()
    super.onRevoke()
  }

  override fun onDestroy() {
    stopTunnel()
    super.onDestroy()
  }

  private fun promoteToForeground() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val mgr = getSystemService(NotificationManager::class.java)
      if (mgr != null && mgr.getNotificationChannel(CHANNEL_ID) == null) {
        val channel = NotificationChannel(
          CHANNEL_ID,
          "Mulverse Safe DNS Shield",
          NotificationManager.IMPORTANCE_LOW,
        ).apply {
          setSound(null, null)
          enableVibration(false)
        }
        mgr.createNotificationChannel(channel)
      }
    }

    val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      Notification.Builder(this, CHANNEL_ID)
    } else {
      @Suppress("DEPRECATION")
      Notification.Builder(this)
    }

    val notification = builder
      .setContentTitle("Mulverse Safe DNS Shield")
      .setContentText("Local DNS protection active")
      .setSmallIcon(android.R.drawable.ic_lock_lock)
      .setOngoing(true)
      .build()

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      startForeground(
        NOTIFICATION_ID,
        notification,
        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
      )
    } else {
      startForeground(NOTIFICATION_ID, notification)
    }
  }

  private fun startTunnel() {
    if (isRunning.get()) return
    promoteToForeground()

    val builder = Builder()
      .setSession("Mulverse Safe Shield")
      .addAddress("10.10.0.1", 32)
      .addDnsServer("10.10.0.2")
      .addRoute("10.10.0.2", 32)
      .setMtu(1500)

    try {
      builder.addDisallowedApplication(packageName)
    } catch (_: Exception) {
    }

    val pfd = builder.establish() ?: run {
      stopForegroundCompat()
      return
    }
    tunInterface = pfd
    isRunning.set(true)

    val threadIdx = AtomicInteger(1)
    dnsExecutor = ThreadPoolExecutor(
      2,
      8,
      30L,
      TimeUnit.SECONDS,
      ArrayBlockingQueue(64),
      ThreadFactory { runnable ->
        Thread(runnable, "SafeDnsWorker-${threadIdx.getAndIncrement()}").apply {
          isDaemon = true
        }
      },
      ThreadPoolExecutor.DiscardOldestPolicy(),
    )

    workerThread = Thread({
      runDnsLoop(pfd)
    }, "SafeLocalVpnDnsLoop").apply { start() }
  }

  private fun stopForegroundCompat() {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
      stopForeground(STOP_FOREGROUND_REMOVE)
    } else {
      @Suppress("DEPRECATION")
      stopForeground(true)
    }
  }

  private fun stopTunnel() {
    isRunning.set(false)
    dnsExecutor?.shutdownNow()
    dnsExecutor = null
    synchronized(dnsCacheLock) {
      dnsCache.clear()
    }
    try {
      tunInterface?.close()
    } catch (_: Exception) {
    }
    tunInterface = null
    workerThread?.interrupt()
    workerThread = null
    stopForegroundCompat()
  }

  private fun writeTunReply(output: FileOutputStream, replyPacket: ByteArray) {
    synchronized(tunWriteLock) {
      try {
        output.write(replyPacket)
      } catch (_: IOException) {
        // Tunnel closed concurrently.
      }
    }
  }

  private fun lookupDnsCache(key: String, txIdHi: Byte, txIdLo: Byte): ByteArray? {
    val nowMs = System.currentTimeMillis()
    synchronized(dnsCacheLock) {
      val entry = dnsCache[key] ?: return null
      if (entry.expiresAtMs <= nowMs) {
        dnsCache.remove(key)
        return null
      }
      return rewriteTransactionId(entry.responsePayload, txIdHi, txIdLo)
    }
  }

  private fun storeDnsCache(key: String, responsePayload: ByteArray) {
    if (responsePayload.size < 12) return
    val rcode = responsePayload[3].toInt() and 0x0F
    if (rcode != 0) return
    val ttlSecs = extractMinAnswerTtlSeconds(responsePayload)
    val expiresAtMs = System.currentTimeMillis() + ttlSecs * 1000L
    synchronized(dnsCacheLock) {
      dnsCache[key] = CachedDnsEntry(responsePayload.copyOf(), expiresAtMs)
    }
  }

  private fun rewriteTransactionId(cached: ByteArray, txIdHi: Byte, txIdLo: Byte): ByteArray {
    val out = cached.copyOf()
    if (out.size >= 2) {
      out[0] = txIdHi
      out[1] = txIdLo
    }
    return out
  }

  private fun runDnsLoop(pfd: ParcelFileDescriptor) {
    val input = FileInputStream(pfd.fileDescriptor)
    val output = FileOutputStream(pfd.fileDescriptor)
    val packet = ByteArray(32767)
    val upstreamDns = InetAddress.getByName("1.1.1.1")

    while (isRunning.get() && !Thread.currentThread().isInterrupted) {
      val length = try {
        input.read(packet)
      } catch (_: Exception) {
        break
      }
      if (length < 28) continue

      val version = (packet[0].toInt() ushr 4) and 0x0F
      if (version != 4) continue
      val ihl = (packet[0].toInt() and 0x0F) * 4
      val protocol = packet[9].toInt() and 0xFF
      if (protocol != 17 || length < ihl + 8) continue // UDP only

      val dstPort = ((packet[ihl + 2].toInt() and 0xFF) shl 8) or (packet[ihl + 3].toInt() and 0xFF)
      if (dstPort != 53) continue

      val dnsOffset = ihl + 8
      val dnsLength = length - dnsOffset
      if (dnsLength < 12) continue

      inspectedCount.incrementAndGet()
      val question = parseDnsQuestion(packet, dnsOffset, length)

      // 1. Live blocklist check always bypasses cache.
      if (question != null && isDomainBlocked(question.domain)) {
        blockedCount.incrementAndGet()
        lastBlockedDomain = question.domain
        val nxResponse = buildNxDomainResponse(packet, dnsOffset, dnsLength)
        writeTunReply(output, buildIpv4UdpReply(packet, ihl, nxResponse))
        continue
      }

      // 2. Bounded LRU+TTL cache hit avoids socket & upstream latency.
      val cacheKey = question?.cacheKey()
      if (cacheKey != null) {
        val cached = lookupDnsCache(cacheKey, packet[dnsOffset], packet[dnsOffset + 1])
        if (cached != null) {
          cacheHitsCount.incrementAndGet()
          writeTunReply(output, buildIpv4UdpReply(packet, ihl, cached))
          continue
        }
      }

      // 3. Cache miss: forward concurrently so slow upstream queries never stall the TUN loop.
      val executor = dnsExecutor ?: break
      val reqCopy = packet.copyOf(length)
      executor.execute {
        if (!isRunning.get()) return@execute
        val dnsResponse = forwardDnsQuery(reqCopy, dnsOffset, dnsLength, upstreamDns) ?: return@execute
        if (cacheKey != null) {
          storeDnsCache(cacheKey, dnsResponse)
        }
        writeTunReply(output, buildIpv4UdpReply(reqCopy, ihl, dnsResponse))
      }
    }
  }

  private fun forwardDnsQuery(
    packet: ByteArray,
    offset: Int,
    length: Int,
    upstream: InetAddress,
  ): ByteArray? {
    var socket: DatagramSocket? = null
    return try {
      socket = DatagramSocket()
      protect(socket)
      socket.soTimeout = 2000
      val req = DatagramPacket(packet, offset, length, upstream, 53)
      socket.send(req)
      val buf = ByteArray(4096)
      val resp = DatagramPacket(buf, buf.size)
      socket.receive(resp)
      buf.copyOf(resp.length)
    } catch (_: Exception) {
      null
    } finally {
      try {
        socket?.close()
      } catch (_: Exception) {
      }
    }
  }

  private fun skipDnsName(buf: ByteArray, start: Int, limit: Int): Int {
    var pos = start
    var jumps = 0
    while (pos < limit) {
      val len = buf[pos].toInt() and 0xFF
      if (len == 0) return pos + 1
      if ((len and 0xC0) == 0xC0) {
        // Pointer compression occupies 2 bytes in-line.
        if (pos + 1 >= limit) return -1
        jumps++
        if (jumps > 16) return -1
        return pos + 2
      }
      if ((len and 0xC0) != 0) return -1
      pos += 1 + len
      if (pos > limit) return -1
    }
    return -1
  }

  private fun extractMinAnswerTtlSeconds(dnsResp: ByteArray): Long {
    if (dnsResp.size < 12) return DEFAULT_TTL_SECS
    val qdCount = ((dnsResp[4].toInt() and 0xFF) shl 8) or (dnsResp[5].toInt() and 0xFF)
    val anCount = ((dnsResp[6].toInt() and 0xFF) shl 8) or (dnsResp[7].toInt() and 0xFF)
    if (anCount == 0) return DEFAULT_TTL_SECS

    var pos = 12
    for (i in 0 until qdCount) {
      pos = skipDnsName(dnsResp, pos, dnsResp.size)
      if (pos < 0 || pos + 4 > dnsResp.size) return DEFAULT_TTL_SECS
      pos += 4 // QTYPE + QCLASS
    }

    var minTtl = Long.MAX_VALUE
    for (i in 0 until anCount) {
      pos = skipDnsName(dnsResp, pos, dnsResp.size)
      if (pos < 0 || pos + 10 > dnsResp.size) break
      val ttl = ((dnsResp[pos + 4].toLong() and 0xFF) shl 24) or
        ((dnsResp[pos + 5].toLong() and 0xFF) shl 16) or
        ((dnsResp[pos + 6].toLong() and 0xFF) shl 8) or
        (dnsResp[pos + 7].toLong() and 0xFF)
      val rdLength = ((dnsResp[pos + 8].toInt() and 0xFF) shl 8) or (dnsResp[pos + 9].toInt() and 0xFF)
      if (ttl > 0 && ttl < minTtl) {
        minTtl = ttl
      }
      pos += 10 + rdLength
      if (pos > dnsResp.size) break
    }

    if (minTtl == Long.MAX_VALUE) return DEFAULT_TTL_SECS
    return minTtl.coerceIn(MIN_TTL_SECS, MAX_TTL_SECS)
  }

  private fun parseDnsQuestion(packet: ByteArray, dnsOffset: Int, totalLen: Int): DnsQuestion? {
    var pos = dnsOffset + 12
    val labels = ArrayList<String>()
    while (pos < totalLen) {
      val len = packet[pos].toInt() and 0xFF
      if (len == 0) {
        pos++
        break
      }
      if ((len and 0xC0) != 0) return null
      pos++
      if (pos + len > totalLen) return null
      labels.add(String(packet, pos, len, Charsets.UTF_8))
      pos += len
    }
    if (labels.isEmpty() || pos + 4 > totalLen) return null
    val qtype = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
    val qclass = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
    return DnsQuestion(labels.joinToString("."), qtype, qclass)
  }

  private fun buildNxDomainResponse(packet: ByteArray, offset: Int, length: Int): ByteArray {
    val resp = packet.copyOfRange(offset, offset + length)
    if (resp.size >= 4) {
      resp[2] = ((resp[2].toInt() and 0x7F) or 0x80).toByte() // QR=1
      resp[3] = ((resp[3].toInt() and 0xF0) or 0x03).toByte() // RCODE=3 (NXDOMAIN)
    }
    return resp
  }

  private fun buildIpv4UdpReply(req: ByteArray, reqIhl: Int, dnsPayload: ByteArray): ByteArray {
    val ipHeaderLen = 20
    val udpHeaderLen = 8
    val totalLen = ipHeaderLen + udpHeaderLen + dnsPayload.size
    val out = ByteArray(totalLen)

    // IPv4 header
    out[0] = 0x45
    out[1] = 0x00
    out[2] = ((totalLen ushr 8) and 0xFF).toByte()
    out[3] = (totalLen and 0xFF).toByte()
    out[4] = 0x00
    out[5] = 0x00
    out[6] = 0x40
    out[7] = 0x00
    out[8] = 64 // TTL
    out[9] = 17 // UDP
    // Swap src/dst IP
    System.arraycopy(req, 16, out, 12, 4)
    System.arraycopy(req, 12, out, 16, 4)
    val ipChecksum = checksum(out, 0, ipHeaderLen)
    out[10] = ((ipChecksum ushr 8) and 0xFF).toByte()
    out[11] = (ipChecksum and 0xFF).toByte()

    // UDP header (swap src/dst ports)
    val udpLen = udpHeaderLen + dnsPayload.size
    out[20] = req[reqIhl + 2]
    out[21] = req[reqIhl + 3]
    out[22] = req[reqIhl]
    out[23] = req[reqIhl + 1]
    out[24] = ((udpLen ushr 8) and 0xFF).toByte()
    out[25] = (udpLen and 0xFF).toByte()
    out[26] = 0x00
    out[27] = 0x00

    System.arraycopy(dnsPayload, 0, out, 28, dnsPayload.size)
    return out
  }

  private fun checksum(buf: ByteArray, offset: Int, len: Int): Int {
    var sum = 0L
    var i = offset
    while (i < offset + len - 1) {
      val word = ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
      sum += word
      i += 2
    }
    if (len % 2 == 1) {
      sum += (buf[offset + len - 1].toInt() and 0xFF) shl 8
    }
    while ((sum ushr 16) != 0L) {
      sum = (sum and 0xFFFF) + (sum ushr 16)
    }
    return (sum.inv() and 0xFFFF).toInt()
  }
}
