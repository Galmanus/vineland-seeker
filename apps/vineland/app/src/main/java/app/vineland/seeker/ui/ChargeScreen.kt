package app.vineland.seeker.ui

import android.content.Intent
import android.view.HapticFeedbackConstants
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import app.vineland.seeker.R
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.vineland.seeker.Native
import app.vineland.seeker.data.Devnet
import app.vineland.seeker.data.PriceTable
import app.vineland.seeker.data.formatFiat
import app.vineland.seeker.data.formatUsdc
import app.vineland.seeker.nfc.ChargeTagService
import app.vineland.seeker.data.AnyToken
import app.vineland.seeker.data.Mainnet
import kotlinx.coroutines.delay
import java.security.SecureRandom

/** A charge on show: its URI, the USDC asked and the merchant's balance before it. */
private data class Showing(
    val uri: String, val fiatCents: Long, val usdc: Long, val account: String, val before: Long,
    /** Plan 8: a customer may pay with any token on mainnet, so mainnet USDC is watched too. */
    val mainAccount: String = "", val mainBefore: Long = -1,
)

/**
 * The merchant's side: an amount in the local currency, priced in USDC from
 * CoinGecko, shown as an NFC tag (ChargeTagService) for the customer's phone
 * to read. Paid when this wallet's USDC account rises by at least the ask:
 * no memo on chain, matching is by amount and time (plan 7).
 */
@Composable
fun ChargeScreen(
    owner: String,
    prices: PriceTable?,
    currency: String?,
    nfcState: String?,
    onBack: () -> Unit,
    onPaid: (Long) -> Unit,
) {
    var amount by rememberSaveable { mutableStateOf("") }
    var showing by remember { mutableStateOf<Showing?>(null) }
    var paid by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val view = LocalView.current
    val ctx = LocalContext.current
    val cur = currency ?: prices?.choices()?.firstOrNull()
    val cents = parseCents(amount)
    val rate = cur?.let { prices?.usdcMicro?.get(it) }

    DisposableEffect(Unit) { onDispose { ChargeTagService.clear() } }

    // Paid: the wallet's USDC account rose by at least the ask.
    LaunchedEffect(showing) {
        val s = showing ?: return@LaunchedEffect
        // Until the balance before the charge is read there is nothing to
        // compare with (a merchant holding USDC would read as paid).
        if (s.before < 0 || s.mainBefore < 0) return@LaunchedEffect
        while (!paid) {
            delay(2_000)
            val now = runCatching { Devnet.tokenMicro(s.account) }.getOrNull()
            val main = runCatching { Mainnet.balances(listOf(s.mainAccount))[0].second }.getOrNull()
            if ((now != null && now - s.before >= s.usdc) || (main != null && main - s.mainBefore >= s.usdc)) {
                paid = true
                ChargeTagService.clear()
                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                onPaid(s.usdc)
            }
        }
    }

    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).imePadding()
            .padding(horizontal = 24.dp, vertical = 8.dp),
    ) {
        TextAction("Back", onBack)
        Spacer(Modifier.height(20.dp))
        val s = showing
        if (s == null) {
            Text("Charge", style = Type.Title)
            Spacer(Modifier.height(8.dp))
            Text("Ask in your currency. The customer pays in USDC at CoinGecko's price.", style = Type.Body.copy(color = Noir.Ash))
            Spacer(Modifier.height(32.dp))
            Text("Amount", style = Type.Caption)
            Row(verticalAlignment = Alignment.Bottom) {
                BasicTextField(
                    amount, { v -> if (v.length <= 9 && v.all { it.isDigit() || it == '.' || it == ',' }) amount = v },
                    textStyle = Type.Display, cursorBrush = SolidColor(Noir.Bone), singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal, imeAction = ImeAction.Done),
                    modifier = Modifier.width(IntrinsicSize.Min).widthIn(min = 34.dp),
                    decorationBox = { inner -> Box { if (amount.isEmpty()) Text("0", style = Type.Display.copy(color = Noir.Seam)); inner() } },
                )
                Spacer(Modifier.width(10.dp))
                Text(cur?.uppercase() ?: "", style = Type.Title.copy(color = Noir.Ash), modifier = Modifier.padding(bottom = 9.dp))
            }
            Spacer(Modifier.height(12.dp))
            if (cents != null && cents > 0 && rate != null) {
                val usdc = (cents * 10_000L * 1_000_000L + rate - 1) / rate
                Text("≈ ${formatUsdc(usdc)} USDC", style = Type.Body)
            }
            Spacer(Modifier.height(4.dp))
            Text(prices?.attribution ?: "Prices unavailable: the relayer didn't answer.", style = Type.Caption)
            Spacer(Modifier.weight(1f))
            if (error != null) {
                Text(error!!, style = Type.Caption)
                Spacer(Modifier.height(10.dp))
            }
            GoldButton(
                if (cents != null && cents > 0 && cur != null) "Charge ${formatFiat(cents, cur)}" else "Charge",
                {
                    error = null
                    val ref = ByteArray(8).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
                    val r = Native.chargeMake(owner, cents ?: 0, cur ?: "", rate ?: 0, ref, "").lines()
                    if (r.firstOrNull() != "ok") {
                        error = r.getOrElse(1) { "The charge couldn't be made." }
                    } else {
                        val account = Native.address("ata", owner, Devnet.USDC_MINT, 0)
                        ChargeTagService.show(r[1])
                        showing = Showing(r[1], cents ?: 0, r[2].toLong(), account, -1)
                    }
                },
                enabled = cents != null && cents > 0 && rate != null && cur != null,
            )
            Spacer(Modifier.height(8.dp))
        } else {
            // Read the balance before the charge once, then poll against it.
            LaunchedEffect(s.uri) {
                if (s.before < 0) {
                    // A failed read is not a zero balance (a merchant holding
                    // USDC would read as paid at once): retry until both read.
                    val main = Native.address("ata", owner, AnyToken.USDC_MAINNET, 0)
                    var b: Long? = null
                    var mb: Long? = null
                    while (b == null || mb == null) {
                        if (b == null) b = runCatching { Devnet.tokenMicro(s.account) }.getOrNull()
                        if (mb == null) mb = runCatching { Mainnet.balances(listOf(main))[0].second }.getOrNull()
                        if (b == null || mb == null) delay(2_000)
                    }
                    showing = s.copy(before = b, mainAccount = main, mainBefore = mb)
                }
            }
            Spacer(Modifier.weight(1f))
            Box(Modifier.size(96.dp).clip(CircleShape).background(if (paid) Noir.Gold else Noir.Seam), contentAlignment = Alignment.Center) {
                Image(painterResource(if (paid) R.drawable.ic_charge else R.drawable.ic_tap), null, Modifier.size(40.dp), colorFilter = ColorFilter.tint(if (paid) Noir.Night else Noir.Glow))
            }
            Spacer(Modifier.height(28.dp))
            Text(if (paid) "Paid" else "Hold their phone to the back of this one", style = Type.Title)
            Spacer(Modifier.height(20.dp))
            Text(formatFiat(s.fiatCents, cur ?: "usd"), style = Type.Display)
            Text("${formatUsdc(s.usdc)} USDC", style = Type.Body.copy(color = Noir.Ash))
            Spacer(Modifier.height(8.dp))
            Text(prices?.attribution ?: "Price data by CoinGecko", style = Type.Caption)
            Spacer(Modifier.height(20.dp))
            Text(
                when {
                    paid -> "The USDC is in your wallet."
                    nfcState != null -> nfcState
                    else -> "Waiting for the payment. It shows here the moment it lands."
                },
                style = Type.Body.copy(color = Noir.Ash),
            )
            Spacer(Modifier.weight(1f))
            if (!paid) {
                // No NFC on their side: the same charge, sent as a message.
                QuietButton("Share charge link", {
                    val text = "Pay ${formatFiat(s.fiatCents, cur ?: "usd")} with Vineland: ${s.uri}"
                    runCatching {
                        ctx.startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text), "Share charge"))
                    }
                })
                Spacer(Modifier.height(10.dp))
            }
            GoldButton(if (paid) "Done" else "Cancel", { ChargeTagService.clear(); if (paid) onBack() else showing = null })
            Spacer(Modifier.height(8.dp))
        }
    }
}

/** "50", "50.5", "50,50" → cents; null if it isn't an amount. */
private fun parseCents(text: String): Long? {
    val t = text.trim().replace(',', '.')
    if (t.isEmpty() || t.count { it == '.' } > 1) return null
    val (whole, frac) = t.split('.').let { it[0] to it.getOrElse(1) { "" } }
    if (frac.length > 2 || (whole.isEmpty() && frac.isEmpty())) return null
    return runCatching { (whole.ifEmpty { "0" }.toLong()) * 100 + frac.padEnd(2, '0').toLong() }.getOrNull()
}
