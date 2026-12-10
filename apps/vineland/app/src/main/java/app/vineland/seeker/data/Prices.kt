package app.vineland.seeker.data

import java.text.NumberFormat
import java.util.Currency
import java.util.Locale

/**
 * The CoinGecko table the relayer proxies (GET /prices): USDC priced in a
 * fixed basket of 12 currencies. Every phone downloads the whole basket, so
 * the relayer never learns which currency a phone shows or pays in. The
 * CoinGecko key stays on the relayer; it is never in the APK.
 */
data class PriceTable(val usdcMicro: Map<String, Long>, val updatedAtS: Long, val attribution: String) {
    /** Seconds since CoinGecko updated the price. */
    fun ageS(nowMs: Long = System.currentTimeMillis()): Long = (nowMs / 1000 - updatedAtS).coerceAtLeast(0)

    /** The USDC peg against USD, with plan 7's bounds; a table over 10 minutes old is Stale. */
    fun peg(nowMs: Long = System.currentTimeMillis()): Peg {
        if (ageS(nowMs) > 600) return Peg.Stale
        val usd = usdcMicro["usd"] ?: return Peg.Stale
        return when (usd) {
            in 995_000..1_005_000 -> Peg.Ok
            in 980_001..1_019_999 -> Peg.Warn
            else -> Peg.Off
        }
    }

    /**
     * The currency to show USDC in: the country of the SIM or network first
     * (a phone set to US English in Brazil still means reais), then the
     * locale's; never USD, where USDC is 1 by design. Null if none is in
     * the basket.
     */
    fun localCurrency(country: String?, locale: Locale = Locale.getDefault()): String? =
        listOfNotNull(country?.takeIf { it.isNotBlank() }?.let { Locale("", it.uppercase()) }, locale)
            .mapNotNull { l -> runCatching { Currency.getInstance(l).currencyCode.lowercase() }.getOrNull() }
            .firstOrNull { it != "usd" && it in usdcMicro }

    /** The basket without USD, in a fixed order: what a tap on the strip cycles through. */
    fun choices(): List<String> = usdcMicro.keys.filter { it != "usd" }.sorted()

    /** One USDC in [currency], formatted for this phone ("R$ 5,68"). */
    fun formatOneUsdc(currency: String, locale: Locale = Locale.getDefault()): String? {
        val micro = usdcMicro[currency] ?: return null
        val f = NumberFormat.getCurrencyInstance(locale).apply {
            this.currency = Currency.getInstance(currency.uppercase())
            minimumFractionDigits = 2
            maximumFractionDigits = 2
        }
        return f.format(micro / 1_000_000.0)
    }
}

enum class Peg { Ok, Warn, Off, Stale }
