package io.github.romanvht.byedpi.core

import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketAddress
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread

internal class LocalDnsProxy(
    upstreamDns: String,
    hostsRules: String,
    private val logFile: File? = null,
    private val protectSocket: (DatagramSocket) -> Boolean,
) {
    companion object {
        private const val TAG = "LocalDnsProxy"
        private const val DNS_PORT = 53
        private const val UPSTREAM_TIMEOUT_MS = 4000
        private const val DEFAULT_TTL = 300
        private const val TYPE_A = 1
        private const val TYPE_AAAA = 28
        private const val CLASS_IN = 1
        private const val MAX_LOG_LINES = 80
    }

    private val resolver = HostsResolver.parse(hostsRules)
    private val upstreamAddress: InetAddress = InetAddress.getByName(upstreamDns.ifBlank { "1.1.1.1" })
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val totalQueries = AtomicInteger(0)
    private val hostsHits = AtomicInteger(0)
    private val logLock = Any()
    private val recentLogs = ArrayDeque<String>(MAX_LOG_LINES)
    private val timeFormat = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Volatile
    private var running = false
    private var serverSocket: DatagramSocket? = null
    private var listenerThread: Thread? = null

    fun start(): Int {
        val socket = DatagramSocket(0)
        serverSocket = socket
        running = true
        appendLog("DNS proxy started (port=${socket.localPort}, upstream=${upstreamAddress.hostAddress})")
        listenerThread = thread(name = "LocalDnsProxy", isDaemon = true) {
            val buffer = ByteArray(4096)
            while (running && !socket.isClosed) {
                try {
                    val packet = DatagramPacket(buffer, buffer.size)
                    socket.receive(packet)
                    val clientAddress = packet.address
                    if (clientAddress == null || !clientAddress.isLoopbackAddress) continue
                    val query = packet.data.copyOf(packet.length)
                    val replyTo = packet.socketAddress
                    handlePacket(socket, query, replyTo)
                } catch (e: Exception) {
                    if (running && !socket.isClosed) {
                        Log.w(TAG, "DNS receive error", e)
                    }
                }
            }
        }
        return socket.localPort
    }

    fun stop() {
        running = false
        try {
            serverSocket?.close()
        } catch (_: Exception) {
        }
        serverSocket = null
        scope.cancel()
        listenerThread?.interrupt()
        listenerThread = null
    }

    private fun handlePacket(socket: DatagramSocket, query: ByteArray, replyTo: SocketAddress) {
        totalQueries.incrementAndGet()
        val question = DnsCodec.parseQuestion(query)
        val response = tryBuildLocalResponse(query, resolver)
        if (response != null) {
            hostsHits.incrementAndGet()
            if (question != null) {
                appendLog("[HOSTS] ${question.qname} (type=${question.qtype})")
            }
            scope.launch {
                try {
                    socket.send(DatagramPacket(response, response.size, replyTo))
                } catch (e: Exception) {
                    if (running) Log.w(TAG, "Failed to send local DNS response", e)
                }
            }
            return
        }

        if (question != null && (question.qname.contains("yt") || question.qname.contains("goog"))) {
            appendLog("[DNS] ${question.qname} (type=${question.qtype}) -> upstream")
        }

        scope.launch {
            forwardToUpstream(socket, query, replyTo, question?.qname)
        }
    }

    private fun forwardToUpstream(
        server: DatagramSocket,
        query: ByteArray,
        replyTo: SocketAddress,
        qname: String?,
    ) {
        var upstream: DatagramSocket? = null
        try {
            upstream = DatagramSocket()
            if (!protectSocket(upstream)) {
                Log.w(TAG, "Failed to protect upstream DNS socket")
            }
            upstream.soTimeout = UPSTREAM_TIMEOUT_MS
            upstream.send(DatagramPacket(query, query.size, upstreamAddress, DNS_PORT))

            val respBuffer = ByteArray(4096)
            val respPacket = DatagramPacket(respBuffer, respBuffer.size)
            upstream.receive(respPacket)

            if (running && !server.isClosed) {
                server.send(DatagramPacket(respPacket.data, respPacket.length, replyTo))
            }
        } catch (e: Exception) {
            if (running) {
                Log.d(TAG, "Upstream DNS forward failed: ${e.message}")
                appendLog("[ERR] ${qname ?: "?"}: ${e.message}")
            }
        } finally {
            try {
                upstream?.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun appendLog(line: String) {
        val file = logFile ?: return
        val entry = "${timeFormat.format(Date())} $line"
        synchronized(logLock) {
            if (recentLogs.size >= MAX_LOG_LINES) {
                recentLogs.removeFirst()
            }
            recentLogs.addLast(entry)
            try {
                val header = "Total DNS: ${totalQueries.get()} | Hosts hits: ${hostsHits.get()}\n"
                file.writeText(header + recentLogs.joinToString("\n"))
            } catch (_: Exception) {
            }
        }
    }

    internal data class DnsQuestion(
        val qname: String,
        val qtype: Int,
        val qclass: Int,
        val questionEndOffset: Int,
    )

    internal object DnsCodec {
        fun parseQuestion(packet: ByteArray): DnsQuestion? {
            if (packet.size < 12) return null
            val flags = ((packet[2].toInt() and 0xFF) shl 8) or (packet[3].toInt() and 0xFF)
            val isResponse = (flags and 0x8000) != 0
            val opcode = (flags shr 11) and 0x0F
            val qdcount = ((packet[4].toInt() and 0xFF) shl 8) or (packet[5].toInt() and 0xFF)
            if (isResponse || opcode != 0 || qdcount != 1) return null

            val labels = StringBuilder()
            var pos = 12
            while (pos < packet.size) {
                val len = packet[pos].toInt() and 0xFF
                pos++
                if (len == 0) break
                if ((len and 0xC0) != 0 || pos + len > packet.size) return null
                if (labels.isNotEmpty()) labels.append('.')
                for (i in 0 until len) {
                    labels.append((packet[pos + i].toInt() and 0xFF).toChar())
                }
                pos += len
            }

            if (pos + 4 > packet.size) return null
            val qtype = ((packet[pos].toInt() and 0xFF) shl 8) or (packet[pos + 1].toInt() and 0xFF)
            val qclass = ((packet[pos + 2].toInt() and 0xFF) shl 8) or (packet[pos + 3].toInt() and 0xFF)
            return DnsQuestion(labels.toString(), qtype, qclass, pos + 4)
        }

        fun buildLocalResponse(query: ByteArray, resolver: HostsResolver): ByteArray? {
            val question = parseQuestion(query) ?: return null
            if (question.qclass != CLASS_IN) return null
            val entry = resolver.resolve(question.qname) ?: return null

            val rdata: ByteArray? = when (question.qtype) {
                TYPE_A -> entry.ipv4
                TYPE_AAAA -> entry.ipv6
                else -> null
            }

            val out = ByteArrayOutputStream(question.questionEndOffset + 32)
            // Transaction ID
            out.write(query[0].toInt() and 0xFF)
            out.write(query[1].toInt() and 0xFF)
            // Flags: QR=1, RD=copied from query, RA=1, RCODE=0
            val rd = query[2].toInt() and 0x01
            out.write(0x81 or rd)
            out.write(0x80)
            // QDCOUNT = 1
            out.write(0x00)
            out.write(0x01)
            // ANCOUNT = 1 if rdata != null else 0 (NODATA)
            out.write(0x00)
            out.write(if (rdata != null) 0x01 else 0x00)
            // NSCOUNT = 0, ARCOUNT = 0
            out.write(0x00); out.write(0x00)
            out.write(0x00); out.write(0x00)
            // Question section (copied verbatim)
            out.write(query, 12, question.questionEndOffset - 12)

            if (rdata != null) {
                // Name pointer to offset 12 (0xC00C)
                out.write(0xC0); out.write(0x0C)
                // TYPE
                out.write((question.qtype shr 8) and 0xFF)
                out.write(question.qtype and 0xFF)
                // CLASS = IN
                out.write(0x00); out.write(0x01)
                // TTL = 300s
                out.write((DEFAULT_TTL shr 24) and 0xFF)
                out.write((DEFAULT_TTL shr 16) and 0xFF)
                out.write((DEFAULT_TTL shr 8) and 0xFF)
                out.write(DEFAULT_TTL and 0xFF)
                // RDLENGTH + RDATA
                out.write((rdata.size shr 8) and 0xFF)
                out.write(rdata.size and 0xFF)
                out.write(rdata)
            }

            return out.toByteArray()
        }
    }

    private fun tryBuildLocalResponse(query: ByteArray, resolver: HostsResolver): ByteArray? =
        DnsCodec.buildLocalResponse(query, resolver)
}
