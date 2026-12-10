package app.vineland.seeker.data

import java.math.BigInteger

/** Solana's Base58 (Bitcoin alphabet), enough for 32-byte keys. */
object Base58 {
    private const val ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    private val FIFTY_EIGHT = BigInteger.valueOf(58)

    fun encode(bytes: ByteArray): String {
        val zeros = bytes.takeWhile { it == 0.toByte() }.size
        var n = BigInteger(1, bytes)
        val out = StringBuilder()
        while (n.signum() > 0) {
            val (q, r) = n.divideAndRemainder(FIFTY_EIGHT)
            out.append(ALPHABET[r.toInt()])
            n = q
        }
        repeat(zeros) { out.append('1') }
        return out.reverse().toString()
    }

    /** Null when [s] has a character outside the alphabet. */
    fun decode(s: String): ByteArray? {
        var n = BigInteger.ZERO
        for (c in s) {
            val d = ALPHABET.indexOf(c)
            if (d < 0) return null
            n = n.multiply(FIFTY_EIGHT).add(BigInteger.valueOf(d.toLong()))
        }
        val body = n.toByteArray().let { if (it.size > 1 && it[0] == 0.toByte()) it.copyOfRange(1, it.size) else it }
        val zeros = s.takeWhile { it == '1' }.length
        return if (n.signum() == 0) ByteArray(zeros) else ByteArray(zeros) + body
    }
}

fun isAddress(s: String): Boolean = Base58.decode(s.trim())?.size == 32

/** USDC has 6 decimals; amounts travel as micro-USDC. */
const val MICRO_PER_USDC = 1_000_000L

/** Largest value a note holds: the pool rejects values >= 2^48 micro-USDC. */
const val NOTE_MAX_MICRO = (1L shl 48) - 1

/** "25", "25.5" or "25,5" to micro-USDC; null for anything else, more than
 *  six decimals, or more than a note can hold. */
fun parseUsdc(text: String): Long? {
    val t = text.trim().replace(',', '.')
    if (!Regex("""\d+(\.\d{0,6})?|\.\d{1,6}""").matches(t)) return null
    val whole = t.substringBefore('.').ifEmpty { "0" }
    val frac = t.substringAfter('.', "").padEnd(6, '0')
    if (whole.length > 9) return null
    val micro = whole.toLong() * MICRO_PER_USDC + frac.toLong()
    return micro.takeIf { it <= NOTE_MAX_MICRO }
}

/** Two decimals, truncated: a balance is never shown higher than it is. */
fun formatUsdc(micro: Long): String {
    val cents = micro / 10_000
    return "%,d.%02d".format(java.util.Locale.US, cents / 100, cents % 100)
}
