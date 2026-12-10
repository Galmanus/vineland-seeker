package app.vineland.seeker.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlin.random.Random

class AnyTokenTest {
    // SKR as CoinGecko priced it on 2026-12-09 (tokens/multi, top pool SKR / USDC).
    private val skr = TokenPrice("SKR", "Seeker", 6, 0.008658350303, 477_296.5034)
    private val taker = "Bhdw"

    private fun quote(inAmount: Long, minOut: Long, router: String = "metis", feePayer: String? = taker) =
        AnyToken.Quote(inAmount, minOut + 1_000, minOut, router, feePayer, "req", "tx")

    @Test fun input_is_sized_from_coingecko_price_and_rounded_up() {
        // 0.880282 USDC at 1 USDC = 1 USD, SKR at 0.008658... USD: ~101.67 SKR, + 1% slack.
        val raw = AnyToken.inputFor(880_282, skr, usdcUsd = 1.0, slack = 0.01)
        assertEquals(102_684_000.0, raw.toDouble(), 2_000.0)
        assertTrue(AnyToken.inputFor(1, skr, 1.0, 0.0) >= 1)
    }

    @Test fun a_coingecko_scan_reads_as_one_line_and_a_honeypot_is_not_offered() {
        val clean = TokenScan(gtScore = 58.9, top10Pct = 41.0, verified = true, blocks = false, warnings = emptyList())
        assertEquals("CoinGecko scan: trust score 59, no red flags" to false, AnyToken.scanLine(clean))
        val flagged = TokenScan(12.5, 91.2, false, false, listOf("low trust score on CoinGecko", "10 wallets hold most of it"))
        assertEquals("Heads-up: low trust score on CoinGecko, 10 wallets hold most of it" to true, AnyToken.scanLine(flagged))
        assertNull(AnyToken.scanLine(null))
        assertTrue(AnyToken.offerable(skr))
        assertTrue(AnyToken.offerable(skr.copy(scan = clean)))
        assertTrue(!AnyToken.offerable(skr.copy(scan = flagged.copy(blocks = true))))
    }

    @Test fun a_short_quote_grows_the_input_in_proportion() {
        assertEquals(1_002_000L, AnyToken.grow(1_000_000, minOut = 1_000, want = 1_000))
        assertTrue(AnyToken.grow(1_000_000, minOut = 900, want = 1_000) > 1_111_000)
    }

    @Test fun the_referee_passes_a_fair_quote() {
        val input = AnyToken.inputFor(880_282, skr, 1.0, 0.01)
        assertNull(AnyToken.refuse(880_282, skr, 1.0, quote(input, 880_282), taker))
    }

    @Test fun the_referee_refuses_what_coingecko_does_not_back() {
        val fair = AnyToken.inputFor(880_282, skr, 1.0, 0.0)
        // Over the cap.
        assertNotNull(AnyToken.refuse(AnyToken.CAP_MICRO + 1, skr, 1.0, quote(Long.MAX_VALUE / 4, AnyToken.CAP_MICRO + 1), taker))
        // The guaranteed minimum is short of the charge.
        assertNotNull(AnyToken.refuse(880_282, skr, 1.0, quote(fair, 880_281), taker))
        // Jupiter wants 5% more SKR than CoinGecko's price says.
        assertNotNull(AnyToken.refuse(880_282, skr, 1.0, quote(fair * 105 / 100, 880_282), taker))
        // A route that needs a second signer (RFQ, or a sponsored fee).
        assertNotNull(AnyToken.refuse(880_282, skr, 1.0, quote(fair, 880_282, router = "jupiterz"), taker))
        assertNotNull(AnyToken.refuse(880_282, skr, 1.0, quote(fair, 880_282, feePayer = "someone"), taker))
        // Too large for the pool: over 1% of its reserve.
        val thin = skr.copy(liquidityUsd = 50.0)
        assertNotNull(AnyToken.refuse(880_282, thin, 1.0, quote(fair, 880_282), taker))
    }

    @Test fun the_dry_run_must_match_the_quote() {
        val q = quote(1_000_000, 880_282)
        assertNull(AnyToken.simulationRefuses(880_282, 880_300, 1_000_000, 2_100_000, q, inputIsSol = false))
        assertNotNull(AnyToken.simulationRefuses(880_282, 880_281, 1_000_000, 0, q, false))
        assertNotNull(AnyToken.simulationRefuses(880_282, 880_300, 1_000_001, 0, q, false))
        assertNotNull(AnyToken.simulationRefuses(880_282, 880_300, 0, AnyToken.FEE_LAMPORTS + 1, q, false))
        // Paying with SOL: the input itself is SOL.
        assertNull(AnyToken.simulationRefuses(880_282, 880_300, 0, 1_000_000 + 5_000, q, inputIsSol = true))
        assertNotNull(AnyToken.simulationRefuses(880_282, 880_300, 0, 1_000_000 + AnyToken.FEE_LAMPORTS + 1, q, true))
    }

    @Test fun the_message_is_what_follows_the_signatures() {
        val msg = byteArrayOf(0x80.toByte(), 1, 2, 3)
        val unsigned = byteArrayOf(1) + ByteArray(64) + msg
        val signed = byteArrayOf(1) + ByteArray(64) { 7 } + msg
        assertTrue(AnyToken.messageOf(unsigned).contentEquals(msg))
        assertTrue(AnyToken.messageOf(signed).contentEquals(AnyToken.messageOf(unsigned)))
        val two = byteArrayOf(2) + ByteArray(128) + msg
        assertTrue(AnyToken.messageOf(two).contentEquals(msg))
    }

    @Test fun own_mints_hide_among_popular_ones() {
        val popular = (1..17).map { "P$it" }
        val req = AnyToken.priceRequest(listOf("MINE", "P3"), popular, 30, Random(7))
        assertTrue("MINE" in req)
        assertEquals(req.size, req.toSet().size)
        assertEquals(18, req.size) // every popular mint plus the one of ours it lacks
        // Nothing of ours missing from the popular set: no request at all.
        assertTrue(AnyToken.priceRequest(listOf("P1"), popular, 30, Random(7)).isEmpty())
        // More of ours than fit: the first `max`.
        assertEquals(30, AnyToken.priceRequest((1..40).map { "M$it" }, popular, 30, Random(7)).size)
    }
}
