package com.mulverse.safe.deviceapps

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import org.json.JSONArray
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.nio.ByteBuffer
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

class SafeLocalVpnService : VpnService() {
  companion object {
    const val ACTION_START = "com.mulverse.safe.deviceapps.VPN_START"
    const val ACTION_STOP = "com.mulverse.safe.deviceapps.VPN_STOP"

    val isRunning = AtomicBoolean(false)
    val inspectedCount = AtomicLong(0)
    val blockedCount = AtomicLong(0)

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

  private var tunInterface: ParcelFileDescriptor? = null
  private var workerThread: Thread? = null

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

  private fun startTunnel() {
    if (isRunning.get()) return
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

    tunInterface = builder.establish() ?: return
    isRunning.set(true)

    workerThread = Thread({
      runDnsLoop(tunInterface!!)
    }, "SafeLocalVpnDnsLoop").apply { start() }
  }

  private fun stopTunnel() {
    isRunning.set(false)
    try {
      tunInterface?.close()
    } catch (_: Exception) {
    }
    tunInterface = null
    workerThread?.interrupt()
    workerThread = null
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
      if (length <= 0) continue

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
      val domain = parseDnsQuestionName(packet, dnsOffset, length)

      val dnsResponse: ByteArray? = if (domain != null && isDomainBlocked(domain)) {
        blockedCount.incrementAndGet()
        lastBlockedDomain = domain
        buildNxDomainResponse(packet, dnsOffset, dnsLength)
      } else {
        forwardDnsQuery(packet, dnsOffset, dnsLength, upstreamDns)
      }

      if (dnsResponse != null) {
        val replyPacket = buildIpv4UdpReply(packet, ihl, dnsResponse)
        try {
          output.write(replyPacket)
        } catch (_: Exception) {
          break
        }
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
      socket.soTimeout = 2500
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

  private fun parseDnsQuestionName(packet: ByteArray, dnsOffset: Int, totalLen: Int): String? {
    var pos = dnsOffset + 12
    val labels = ArrayList<String>()
    while (pos < totalLen) {
      val len = packet[pos].toInt() and 0xFF
      if (len == 0) break
      if ((len and 0xC0) != 0) break
      pos++
      if (pos + len > totalLen) return null
      labels.add(String(packet, pos, len, Charsets.UTF_8))
      pos += len
    }
    return if (labels.isEmpty()) null else labels.joinToString(".")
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
