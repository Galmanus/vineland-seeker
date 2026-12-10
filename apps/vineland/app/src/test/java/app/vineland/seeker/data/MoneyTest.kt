package app.vineland.seeker.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class MoneyTest {
    // Public key bytes of the value-pool program keypair; `solana address -k`
    // prints the same key as Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE.
    private val pool = intArrayOf(
        177, 113, 150, 165, 32, 1, 0, 99, 235, 230, 196, 96, 177, 217, 40, 173,
        47, 49, 185, 248, 49, 108, 239, 246, 176, 212, 184, 71, 99, 223, 60, 115,
    ).map { it.toByte() }.toByteArray()

    @Test fun base58_matches_the_solana_cli() {
        assertEquals("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE", Base58.encode(pool))
        assertArrayEquals(pool, Base58.decode("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE"))
    }

    @Test fun base58_keeps_leading_zero_bytes() {
        assertEquals("11111111111111111111111111111111", Base58.encode(ByteArray(32)))
        assertArrayEquals(ByteArray(32), Base58.decode("11111111111111111111111111111111"))
    }

    @Test fun base58_rejects_characters_outside_the_alphabet() {
        assertNull(Base58.decode("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEi0"))
        assertNull(Base58.decode("O"))
    }

    @Test fun only_32_byte_keys_are_addresses() {
        assertEquals(true, isAddress("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmrEiE"))
        assertEquals(false, isAddress("Cwfd15AtaKXVcukaCak4LMFFm198PDxkoDD798vmr"))
        assertEquals(false, isAddress(""))
    }

    @Test fun usdc_parses_both_decimal_marks_and_six_places_at_most() {
        assertEquals(25_000_000L, parseUsdc("25"))
        assertEquals(25_500_000L, parseUsdc("25.5"))
        assertEquals(25_500_000L, parseUsdc("25,5"))
        assertEquals(1L, parseUsdc("0.000001"))
        assertNull(parseUsdc("0.0000001"))
        assertNull(parseUsdc(""))
        assertNull(parseUsdc("."))
        assertNull(parseUsdc("1.2.3"))
        assertNull(parseUsdc("-4"))
        assertNull(parseUsdc("99999999999999"))
    }

    @Test fun usdc_display_truncates_and_never_rounds_up() {
        assertEquals("0.00", formatUsdc(0))
        assertEquals("25.50", formatUsdc(25_500_000))
        assertEquals("0.99", formatUsdc(999_999))
        assertEquals("1,234.56", formatUsdc(1_234_567_890))
    }
}
