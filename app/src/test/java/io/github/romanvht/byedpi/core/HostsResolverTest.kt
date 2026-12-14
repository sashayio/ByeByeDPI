package io.github.romanvht.byedpi.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayOutputStream

class HostsResolverTest {
    @Test
    fun `parses default rule and resolves exact host`() {
        val resolver = HostsResolver.parse(HostsResolver.DEFAULT_HOSTS_RULES)
        val entry = resolver.resolve("i.ytimg.com")
        assertNotNull(entry)
        assertArrayEquals(byteArrayOf(142.toByte(), 250.toByte(), 197.toByte(), 46), entry?.ipv4)
        assertNull(entry?.ipv6)
        assertNull(resolver.resolve("youtube.com"))
    }

    @Test
    fun `parses comments multiple hosts and wildcards`() {
        val rules = """
            # YouTube thumbnails
            142.250.197.46 i.ytimg.com yt3.ggpht.com # inline comment
            142.250.197.46 *.googlevideo.com
            2001:db8::1 i.ytimg.com
        """.trimIndent()
        val resolver = HostsResolver.parse(rules)

        val ytimg = resolver.resolve("I.YTIMG.COM.")
        assertNotNull(ytimg)
        assertArrayEquals(byteArrayOf(142.toByte(), 250.toByte(), 197.toByte(), 46), ytimg?.ipv4)
        assertNotNull(ytimg?.ipv6)

        assertNotNull(resolver.resolve("yt3.ggpht.com"))
        assertNotNull(resolver.resolve("rr1.sn-4g5e6nsz.googlevideo.com"))
        assertNull(resolver.resolve("googlevideo.com"))
    }

    @Test
    fun `builds A response and AAAA nodata response for ipv4-only host`() {
        val resolver = HostsResolver.parse("142.250.197.46 i.ytimg.com")

        val queryA = buildDnsQuery(0x1234, "i.ytimg.com", 1)
        val respA = LocalDnsProxy.DnsCodec.buildLocalResponse(queryA, resolver)
        assertNotNull(respA)
        // ID matches
        assertEquals(0x12.toByte(), respA!![0])
        assertEquals(0x34.toByte(), respA[1])
        // ANCOUNT == 1
        assertEquals(0.toByte(), respA[6])
        assertEquals(1.toByte(), respA[7])
        // Last 4 bytes are 142.250.197.46
        val ipBytes = respA.copyOfRange(respA.size - 4, respA.size)
        assertArrayEquals(byteArrayOf(142.toByte(), 250.toByte(), 197.toByte(), 46), ipBytes)

        // AAAA query should return NODATA (ANCOUNT = 0, RCODE = 0)
        val queryAAAA = buildDnsQuery(0x5678, "i.ytimg.com", 28)
        val respAAAA = LocalDnsProxy.DnsCodec.buildLocalResponse(queryAAAA, resolver)
        assertNotNull(respAAAA)
        assertEquals(0.toByte(), respAAAA!![6])
        assertEquals(0.toByte(), respAAAA[7])
        assertEquals(0, respAAAA[3].toInt() and 0x0F)

        // Unmatched domain returns null (to be forwarded upstream)
        val queryOther = buildDnsQuery(0x9999, "example.com", 1)
        assertNull(LocalDnsProxy.DnsCodec.buildLocalResponse(queryOther, resolver))
    }

    private fun buildDnsQuery(id: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((id shr 8) and 0xFF)
        out.write(id and 0xFF)
        out.write(0x01); out.write(0x00) // RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT=1
        out.write(0x00); out.write(0x00) // ANCOUNT=0
        out.write(0x00); out.write(0x00) // NSCOUNT=0
        out.write(0x00); out.write(0x00) // ARCOUNT=0
        for (label in domain.split('.')) {
            out.write(label.length)
            out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(0x00)
        out.write((qtype shr 8) and 0xFF)
        out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // QCLASS=IN
        return out.toByteArray()
    }
}
