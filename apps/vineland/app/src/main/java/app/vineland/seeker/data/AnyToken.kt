package app.vineland.seeker.data

import java.math.BigInteger
import kotlin.math.ceil
import kotlin.math.pow
import kotlin.random.Random

/** A token priced by mint on CoinGecko's on-chain API (relayer `/tokens`). */
data class TokenPrice(
    val symbol: String,
    val name: String,
    val decimals: Int,
    val usd: Double,
    /** The deepest of its top pools, in USD; 0 if CoinGecko lists none. */
    val liquidityUsd: Double,
    /** CoinGecko's token info, read by the relayer; null when it has none. */
    val scan: TokenScan? = null,
)

/** What CoinGecko's token info says a payer should know (relayer `prices::Scan`). */
data class TokenScan(
    val gtScore: Double?,
    val top10Pct: Double?,
    val verified: Boolean,
    /** CoinGecko marks it a honeypot: not offered to pay with. */
    val blocks: Boolean,
    /** Plain words, worst first; empty when nothing stands out. */
    val warnings: List<String>,
)

/**
 * Plan 8: pay a charge with any token (mainnet). Jupiter quotes the swap;
 * CoinGecko decides whether the quote is fair before the wallet is asked.
 * Everything here is pure: sizing, the referee, the decoy padding.
 */
object AnyToken {
    /** A token CoinGecko marks as a honeypot is never offered to pay with. */
    fun offerable(p: TokenPrice): Boolean = p.scan?.blocks != true

    /** "Scan before you pay": the line under a token, and whether it warns. Null: no scan. */
    fun scanLine(s: TokenScan?): Pair<String, Boolean>? = when {
        s == null -> null
        s.warnings.isNotEmpty() -> "Heads-up: ${s.warnings.joinToString(", ")}" to true
        s.gtScore != null -> "CoinGecko scan: trust score ${kotlin.math.round(s.gtScore).toInt()}, no red flags" to false
        else -> "CoinGecko scan: no red flags" to false
    }

    const val USDC_MAINNET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
    const val SOL_MINT = "So11111111111111111111111111111111111111112"

    /** At most 25 USDC per token payment while the path is new (Manuel can raise it). */
    const val CAP_MICRO = 25_000_000L
    /** Jupiter may ask at most this much more than CoinGecko's price. */
    const val FAIR_BAND = 0.03
    /** A payment may be at most this share of the token's deepest pool. */
    const val LIQUIDITY_SHARE = 0.01

    /** What Jupiter answered for one input amount (GET /order). */
    data class Quote(
        val inAmount: Long,
        val outAmount: Long,
        /** Jupiter's `otherAmountThreshold`: the least the merchant gets. */
        val minOut: Long,
        val router: String,
        val signatureFeePayer: String?,
        val requestId: String,
        val transaction: String,
    )

    /** Base units of the token worth [usdcMicro] at CoinGecko's price, plus [slack], rounded up. */
    fun inputFor(usdcMicro: Long, t: TokenPrice, usdcUsd: Double, slack: Double): Long {
        val tokens = usdcMicro / 1e6 * usdcUsd / t.usd * (1 + slack)
        return maxOf(1L, ceil(tokens * 10.0.pow(t.decimals)).toLong())
    }

    /** The next input when a quote guarantees [minOut] but [want] is needed: in proportion, plus 0.2%. */
    fun grow(input: Long, minOut: Long, want: Long): Long {
        val num = BigInteger.valueOf(input) * BigInteger.valueOf(want) * BigInteger.valueOf(1002)
        val den = BigInteger.valueOf(maxOf(1L, minOut)) * BigInteger.valueOf(1000)
        val (q, r) = num.divideAndRemainder(den)
        return (if (r.signum() == 0) q else q + BigInteger.ONE).toLong()
    }

    /** Why this quote must not be signed, or null when CoinGecko backs it. */
    fun refuse(chargeMicro: Long, t: TokenPrice, usdcUsd: Double, q: Quote, taker: String): String? {
        if (chargeMicro > CAP_MICRO) return "Token payments are capped at ${formatUsdc(CAP_MICRO)} USDC for now."
        if (q.router != "metis" || q.signatureFeePayer != taker) return "This quote needs a second signer. Try again."
        if (q.minOut < chargeMicro) return "The quote can't guarantee the full amount to the shop."
        val value = chargeMicro / 1e6 * usdcUsd
        val cost = q.inAmount / 10.0.pow(t.decimals) * t.usd
        if (cost > value * (1 + FAIR_BAND)) {
            val over = ((cost / value - 1) * 100).toInt()
            return "The swap asks $over% more ${t.symbol} than CoinGecko's price."
        }
        if (value > t.liquidityUsd * LIQUIDITY_SHARE) return "Too large for ${t.symbol}'s pool: it would move the price."
        return null
    }

    /** SOL a token payment may spend beyond its input: fees, priority, the shop's USDC account rent. */
    const val FEE_LAMPORTS = 10_000_000L

    /**
     * The dry run on mainnet, against the quote: null when the transaction
     * does what was asked and no more. Checked on balances read from Solana,
     * not on what Jupiter says the transaction does.
     */
    fun simulationRefuses(chargeMicro: Long, merchantGain: Long, inputSpent: Long, solSpent: Long, q: Quote, inputIsSol: Boolean): String? {
        if (merchantGain < chargeMicro) return "In a dry run the shop would get less than the charge."
        if (!inputIsSol && inputSpent > q.inAmount) return "In a dry run the swap takes more than quoted."
        if (solSpent > FEE_LAMPORTS + if (inputIsSol) q.inAmount else 0L) return "In a dry run the swap spends more SOL than its fees."
        return null
    }

    /**
     * The message of a serialized transaction (what the signatures cover):
     * the bytes after the compact-u16 signature count and the signatures.
     * The signed transaction must carry the same message that was dry-run.
     */
    fun messageOf(tx: ByteArray): ByteArray {
        var n = 0
        var shift = 0
        var i = 0
        while (true) {
            val b = tx[i++].toInt() and 0xff
            n = n or ((b and 0x7f) shl shift)
            if (b and 0x80 == 0) break
            shift += 7
        }
        return tx.copyOfRange(i + 64 * n, tx.size)
    }

    /**
     * The mints to price at the relayer: ours that the shared popular set
     * lacks, hidden among popular ones up to [max]. Empty when the popular
     * set already covers ours (then nothing about this wallet is asked).
     */
    fun priceRequest(own: List<String>, popular: List<String>, max: Int, rnd: Random): List<String> {
        val missing = own.distinct().filter { it !in popular }.take(max)
        if (missing.isEmpty()) return emptyList()
        val decoys = popular.shuffled(rnd).take(max - missing.size)
        return (missing + decoys).shuffled(rnd)
    }
}
