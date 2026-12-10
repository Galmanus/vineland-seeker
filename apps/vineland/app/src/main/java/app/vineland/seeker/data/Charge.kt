package app.vineland.seeker.data

import app.vineland.seeker.Native
import java.text.NumberFormat
import java.util.Currency
import java.util.Locale

/** A merchant's charge, as read from NFC (or a QR code) and checked here. */
data class Charge(
    val uri: String, val to: String, val fiatCents: Long, val cur: String, val usdc: Long, val ref: String, val name: String,
    /** USDC is off its peg by more than 0.5%: pay with a warning. */
    val pegWarn: Boolean = false,
) {
    fun fiatText(): String = formatFiat(fiatCents, cur)

    companion object {
        /** Parse [uri] and check it against [t] (this phone's own CoinGecko table). */
        fun read(uri: String, t: PriceTable?): Result<Charge> = runCatching {
            val p = Native.chargeParse(uri).lines()
            require(p.firstOrNull() == "ok") { p.getOrElse(1) { "That isn't a Vineland charge." } }
            val c = Charge(uri, p[1], p[2].toLong(), p[3], p[4].toLong(), p[5], p.getOrElse(6) { "" })
            val table = t ?: error("Prices aren't loaded yet; the charge can't be checked against CoinGecko.")
            val k = Native.chargeCheck(uri, table.usdcMicro[c.cur] ?: 0, table.usdcMicro["usd"] ?: 0, table.ageS()).lines()
            require(k.firstOrNull() == "ok") { k.getOrElse(1) { "The charge didn't pass the price check." }.replaceFirstChar { it.uppercase() } + "." }
            c.copy(pegWarn = k.getOrNull(2) == "warn")
        }
    }
}

fun formatFiat(cents: Long, cur: String, locale: Locale = Locale.getDefault()): String =
    runCatching {
        NumberFormat.getCurrencyInstance(locale).apply {
            currency = Currency.getInstance(cur.uppercase())
            minimumFractionDigits = 2
            maximumFractionDigits = 2
        }.format(cents / 100.0)
    }.getOrDefault("${cents / 100}.${"%02d".format(cents % 100)} ${cur.uppercase()}")
