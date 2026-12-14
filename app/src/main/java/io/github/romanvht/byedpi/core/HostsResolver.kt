package io.github.romanvht.byedpi.core

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress

class HostsResolver private constructor(
    private val exact: Map<String, HostEntry>,
    private val wildcards: List<Pair<String, HostEntry>>,
) {
    class HostEntry(
        val ipv4: ByteArray? = null,
        val ipv6: ByteArray? = null,
    )

    fun isEmpty(): Boolean = exact.isEmpty() && wildcards.isEmpty()

    fun resolve(hostname: String): HostEntry? {
        val normalized = hostname.trim().lowercase().trimEnd('.')
        if (normalized.isEmpty()) return null
        exact[normalized]?.let { return it }
        for ((suffix, entry) in wildcards) {
            if (normalized.endsWith(suffix)) return entry
        }
        return null
    }

    companion object {
        const val DEFAULT_HOSTS_RULES = "142.250.197.46 i.ytimg.com"

        private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

        fun parse(rulesText: String): HostsResolver {
            val exactMap = LinkedHashMap<String, HostEntry>()
            val wildcardMap = LinkedHashMap<String, HostEntry>()

            for (rawLine in rulesText.lineSequence()) {
                val line = rawLine.substringBefore('#').trim()
                if (line.isEmpty()) continue
                val parts = line.split(Regex("""\s+"""))
                if (parts.size < 2) continue

                val addr = parseNumericAddress(parts[0]) ?: continue
                val ipv4 = (addr as? Inet4Address)?.address
                val ipv6 = (addr as? Inet6Address)?.address

                for (i in 1 until parts.size) {
                    val host = parts[i].trim().lowercase().trimEnd('.')
                    if (host.isEmpty()) continue
                    if (host.startsWith("*.")) {
                        val suffix = host.substring(1) // ".example.com"
                        if (suffix.length > 1) {
                            wildcardMap[suffix] = mergeEntry(wildcardMap[suffix], ipv4, ipv6)
                        }
                    } else {
                        exactMap[host] = mergeEntry(exactMap[host], ipv4, ipv6)
                    }
                }
            }

            val sortedWildcards = wildcardMap.entries
                .sortedByDescending { it.key.length }
                .map { it.key to it.value }

            return HostsResolver(exactMap, sortedWildcards)
        }

        private fun mergeEntry(existing: HostEntry?, ipv4: ByteArray?, ipv6: ByteArray?): HostEntry {
            if (existing == null) return HostEntry(ipv4, ipv6)
            return HostEntry(
                ipv4 = ipv4 ?: existing.ipv4,
                ipv6 = ipv6 ?: existing.ipv6,
            )
        }

        private fun parseNumericAddress(ip: String): InetAddress? {
            val cleaned = ip.removeSurrounding("[", "]")
            val isIpv4Literal = IPV4_REGEX.matches(cleaned)
            val isIpv6Literal = cleaned.contains(':')
            if (!isIpv4Literal && !isIpv6Literal) return null
            return try {
                InetAddress.getByName(cleaned)
            } catch (_: Exception) {
                null
            }
        }
    }
}
