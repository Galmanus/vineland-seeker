package app.vineland.seeker.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.Image
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import app.vineland.seeker.R
import app.vineland.seeker.data.AnyToken
import app.vineland.seeker.data.Charge
import app.vineland.seeker.data.TokenPay
import app.vineland.seeker.data.PriceTable
import app.vineland.seeker.data.formatFiat
import app.vineland.seeker.data.MICRO_PER_USDC
import app.vineland.seeker.data.Payer
import app.vineland.seeker.data.formatUsdc
import app.vineland.seeker.data.isAddress
import app.vineland.seeker.data.parseUsdc

enum class SendRoute { Fast, Private, Token }

/** Plan 8, the "Any token" route of a charge: what the phone has read and checked so far. */
data class TokenRouteUi(
    /** Null while the wallet is read on mainnet. */
    val options: List<TokenPay.Option>? = null,
    val error: String? = null,
    val picked: TokenPay.Option? = null,
    val quote: AnyToken.Quote? = null,
    val quoting: Boolean = false,
    val quoteError: String? = null,
)

/** Private payments below this are refused by the pool (min_pay). */
private const val PRIVATE_MIN_MICRO = 10 * MICRO_PER_USDC

@Composable
fun PayScreen(
    /** A merchant's charge read by NFC: recipient and amount are fixed by it. */
    charge: Charge?,
    prices: PriceTable?,
    currency: String?,
    fastMicro: Long?,
    privateMicro: Long?,
    largestNote: Long?,
    poolLive: Boolean?,
    quote: Payer.Quote?,
    quoteError: String?,
    token: TokenRouteUi,
    onTokenRoute: () -> Unit,
    onPickToken: (TokenPay.Option) -> Unit,
    pasteText: () -> String?,
    onBack: () -> Unit,
    onPay: (SendRoute, String, Long) -> Unit,
    /** Home's "send to my wallet": the person's own address and the balance it comes out of. */
    presetTo: String? = null,
    presetRoute: SendRoute? = null,
) {
    val own = charge == null && presetTo != null
    // A shop whose wallet holds a Seeker Genesis Token (one per Seeker, read on
    // mainnet from this phone): a real device behind the charge, not a throwaway key.
    val genesis by androidx.compose.runtime.produceState<Long?>(null, charge?.to) {
        value = charge?.to?.let { runCatching { app.vineland.seeker.data.SeekerGenesis.of(it) }.getOrNull() }
    }
    var to by rememberSaveable(charge?.uri, presetTo) { mutableStateOf(charge?.to ?: presetTo ?: "") }
    var amount by rememberSaveable(charge?.uri, presetTo) { mutableStateOf(charge?.let { formatUsdc(it.usdc) } ?: "") }
    var route by rememberSaveable(charge?.uri, presetTo, presetRoute) {
        // Fast unless the vault is known to be short (at a cold start its
        // balance isn't read yet: that is not "short").
        mutableStateOf(presetRoute ?: if (charge == null || fastMicro == null || fastMicro >= charge.usdc) SendRoute.Fast else SendRoute.Private)
    }
    // A charge must arrive whole: Fast pays it as is; Private pays enough
    // that, after the relayer's and Vineland's fees, the merchant gets it.
    val micro = when {
        charge == null -> parseUsdc(amount)
        route == SendRoute.Private -> quote?.let { grossUp(charge.usdc, it) }
        else -> charge.usdc
    }

    val blocked: String? = if (route == SendRoute.Token) when {
        token.error != null -> token.error
        token.options == null -> "Reading your wallet on Solana…"
        token.options.isEmpty() -> "Nothing in this wallet on mainnet is worth this charge."
        token.picked == null -> "Pick what to pay with."
        token.quoting -> "Checking the price with CoinGecko…"
        token.quoteError != null -> token.quoteError
        token.quote == null -> "Checking the price with CoinGecko…"
        else -> null
    } else when {
        charge != null && micro == null -> quoteError ?: "Reaching the relayer…"
        to.isNotBlank() && !isAddress(to) -> "That isn't a Solana address."
        micro == null || micro == 0L -> if (amount.isBlank()) null else "Enter an amount like 25 or 25.50."
        !isAddress(to) -> null
        route == SendRoute.Fast -> when {
            fastMicro == null -> "Reaching your Fast vault…"
            micro > fastMicro ->
                if (fastMicro == 0L) "Your Fast vault is empty. Move a note to Fast from Home first."
                else "Your Fast vault holds ${formatUsdc(fastMicro)} USDC."
            else -> null
        }
        poolLive != true -> "Private payments open when the private pool is on devnet."
        micro < PRIVATE_MIN_MICRO -> "Private payments start at 10 USDC."
        micro > (privateMicro ?: 0L) ->
            if ((privateMicro ?: 0L) == 0L) "Your private balance is 0.00 USDC. Shield USDC first."
            else "Your private balance is ${formatUsdc(privateMicro ?: 0L)} USDC. Shield more first."
        micro > (largestNote ?: 0L) -> "A payment spends one note; your largest is ${formatUsdc(largestNote ?: 0L)} USDC."
        quote == null -> quoteError ?: "Reaching the relayer…"
        micro <= quote.relayerFee -> "That doesn't cover the relayer's fee."
        else -> null
    }
    val ready = blocked == null && micro != null && micro > 0 && isAddress(to)

    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).imePadding()
            .padding(horizontal = 24.dp, vertical = 8.dp),
    ) {
        TextAction("Back", onBack, Modifier.padding(start = 0.dp))
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            Spacer(Modifier.height(20.dp))
            Text(if (own) "Send to your wallet" else "Pay", style = Type.Title)
            if (own) {
                Spacer(Modifier.height(6.dp))
                Text(
                    if (route == SendRoute.Private) "Out of the pool to your connected wallet. Nobody can tell which deposit it came from."
                    else "From your Fast vault to your connected wallet, in one transaction.",
                    style = Type.Body.copy(color = Noir.Ash),
                )
            }
            if (charge != null) {
                Spacer(Modifier.height(16.dp))
                Text(charge.fiatText(), style = Type.Display)
                // The address is what gets paid, so it is always shown; a name
                // is whatever the charge says, so it is marked as such.
                Text(
                    "to ${charge.to.take(6)}…${charge.to.takeLast(6)}, asked as ${formatUsdc(charge.usdc)} USDC",
                    style = Type.Body.copy(color = Noir.Ash),
                )
                if (charge.name.isNotBlank()) {
                    Text("Calls itself \u201c${charge.name}\u201d (not verified)", style = Type.Caption)
                }
                if (genesis != null) {
                    Text("Seeker-verified shop · Genesis #$genesis on mainnet", style = Type.Caption.copy(color = Noir.Gold))
                }
                Text(
                    (prices?.attribution ?: "Price data by CoinGecko") + if (charge.pegWarn) " · USDC is drifting off its dollar peg" else " · checked on this phone",
                    style = Type.Caption.copy(color = if (charge.pegWarn) Noir.Gold else Noir.Ash),
                )
            }
            Spacer(Modifier.height(32.dp))

            if (charge == null) {
                Text("Amount", style = Type.Caption)
                Row(verticalAlignment = Alignment.Bottom) {
                    BasicTextField(
                        amount, readOnly = charge != null, onValueChange = { v -> if (v.length <= 16 && v.all { it.isDigit() || it == '.' || it == ',' }) amount = v },
                        textStyle = Type.Display, cursorBrush = SolidColor(Noir.Bone), singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal, imeAction = ImeAction.Next),
                        // Hug the digits so "USDC" sits right after them.
                        modifier = Modifier.width(IntrinsicSize.Min).widthIn(min = 34.dp),
                        decorationBox = { inner -> Box { if (amount.isEmpty()) Text("0", style = Type.Display.copy(color = Noir.Seam)); inner() } },
                    )
                    Spacer(Modifier.width(10.dp))
                    Text("USDC", style = Type.Title.copy(color = Noir.Ash), modifier = Modifier.padding(bottom = 9.dp))
                    if (own) {
                        Spacer(Modifier.weight(1f))
                        // Fast sends any amount; Private spends one note whole or in part.
                        val all = if (route == SendRoute.Private) largestNote else fastMicro
                        if (all != null && all > 0) TextAction("All", { amount = formatUsdc(all).replace(",", "") })
                    }
                }
                // What it is in the local currency, at CoinGecko's price.
                val rate = currency?.let { prices?.usdcMicro?.get(it) }
                if (charge == null && micro != null && micro > 0 && rate != null && currency != null) {
                    Text(
                        "≈ ${formatFiat((micro.toDouble() * rate / 1e10).toLong(), currency)} · ${prices?.attribution ?: "Price data by CoinGecko"}",
                        style = Type.Caption,
                    )
                }

                Spacer(Modifier.height(28.dp))
                Text("To", style = Type.Caption)
                Spacer(Modifier.height(8.dp))
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Noir.Seam).padding(start = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    BasicTextField(
                        to, readOnly = charge != null, onValueChange = { to = it.trim() }, textStyle = Type.Body, cursorBrush = SolidColor(Noir.Bone), singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Done, autoCorrectEnabled = false),
                        modifier = Modifier.weight(1f).padding(vertical = 16.dp),
                        decorationBox = { inner -> Box { if (to.isEmpty()) Text("Solana address", style = Type.Body.copy(color = Noir.Ash)); inner() } },
                    )
                    if (charge == null) TextAction("Paste", { pasteText()?.let { to = it.trim() } })
                }

            }
            Spacer(Modifier.height(32.dp))
            Text("How it's sent", style = Type.Caption)
            Spacer(Modifier.height(10.dp))
            RouteOption(
                selected = route == SendRoute.Fast, title = "Fast", icon = R.drawable.ic_bolt,
                line = "Signed on this phone with Falcon, a post-quantum signature a quantum computer can't forge. One transaction; the amount and your vault are public.",
                selectedFill = Noir.Seam,
            ) { route = SendRoute.Fast }
            Spacer(Modifier.height(10.dp))
            RouteOption(
                selected = route == SendRoute.Private, title = "Private", icon = R.drawable.ic_shield,
                line = "A post-quantum proof: hash-based, no elliptic curve for a quantum computer to break. Made on this phone, verified on Solana in a few minutes. Nobody can tell which deposit paid.",
                selectedFill = Noir.Lapis,
            ) { route = SendRoute.Private }
            if (charge != null) {
                Spacer(Modifier.height(10.dp))
                RouteOption(
                    selected = route == SendRoute.Token, title = "Any token", icon = R.drawable.ic_send,
                    line = "Pay with what your wallet holds on mainnet; the shop gets USDC. Your wallet signs one ordinary swap (not post-quantum), in public.",
                    selectedFill = Noir.Seam,
                ) { route = SendRoute.Token; onTokenRoute() }
            }
            if (route == SendRoute.Token && charge != null) {
                Spacer(Modifier.height(14.dp))
                TokenPicker(token, prices, currency, onPickToken)
            }
            if (route == SendRoute.Fast && micro != null && micro > 0) {
                Spacer(Modifier.height(14.dp))
                Column(Modifier.card()) {
                    PayLine("They receive", "${formatUsdc(micro)} USDC")
                    PayLine("Network fee", "Paid by the relayer")
                }
            }
            if (route == SendRoute.Private && quote != null && micro != null && micro > quote.relayerFee) {
                Spacer(Modifier.height(14.dp))
                Column(Modifier.card()) {
                    PayLine("They receive", "${formatUsdc(quote.receives(micro))} USDC")
                    PayLine("Relayer fee", "${formatUsdc(quote.relayerFee)} USDC")
                    PayLine("Vineland fee", "${formatUsdc(micro - quote.relayerFee - quote.receives(micro))} USDC")
                }
            }
            Spacer(Modifier.height(24.dp))
        }
        if (blocked != null) {
            Text(blocked, style = Type.Caption)
            Spacer(Modifier.height(10.dp))
        }
        GoldButton(
            if (route == SendRoute.Token) token.picked?.let { "Pay with ${it.symbol}" } ?: "Pay"
            else if (micro != null && micro > 0) "${if (own) "Send" else "Pay"} ${formatUsdc(micro)} USDC" else if (own) "Send" else "Pay",
            { if (micro != null) onPay(route, to, micro) }, enabled = ready,
        )
        Spacer(Modifier.height(8.dp))
    }
}

/** The wallet's tokens worth the charge, and the referee's verdict on the one picked. */
@Composable
private fun TokenPicker(t: TokenRouteUi, prices: PriceTable?, currency: String?, onPick: (TokenPay.Option) -> Unit) {
    val usd = prices?.usdcMicro?.get("usd")
    val local = currency?.let { prices?.usdcMicro?.get(it) }
    fun fiat(valueUsd: Double): String =
        if (usd != null && local != null && currency != null) formatFiat((valueUsd * local / usd * 100).toLong(), currency)
        else "US$ %.2f".format(valueUsd)
    Column(Modifier.card()) {
        val options = t.options.orEmpty()
        if (options.isEmpty()) {
            Text(
                when {
                    t.error != null -> t.error
                    t.options == null -> "Reading your wallet on Solana…"
                    else -> "Nothing in this wallet on mainnet is worth this charge."
                },
                style = Type.Caption, modifier = Modifier.padding(vertical = 8.dp),
            )
        }
        for (o in options.take(6)) {
            val on = t.picked?.holding?.mint == o.holding.mint
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                    .selectable(on, role = Role.RadioButton) { onPick(o) }.padding(vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(
                    Modifier.size(36.dp).clip(CircleShape).background(if (on) Noir.Gold else Noir.Night),
                    contentAlignment = Alignment.Center,
                ) { Text(o.symbol.take(3), style = Type.Caption.copy(color = if (on) Noir.Night else Noir.Bone)) }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(o.symbol, style = Type.Body)
                    // Scan before you pay: CoinGecko's token info, in a line.
                    val line = AnyToken.scanLine(o.price.scan)
                    Text(
                        line?.first ?: o.price.name, maxLines = 2,
                        style = Type.Caption.copy(color = if (line?.second == true) Noir.Gold else Noir.Ash),
                    )
                }
                Text(fiat(o.usd), style = Type.Body)
            }
        }
        val o = t.picked
        val q = t.quote
        if (o != null && q != null && !t.quoting) {
            Spacer(Modifier.height(6.dp))
            PayLine("You pay", "${tokenAmount(q.inAmount, o.holding.decimals)} ${o.symbol}")
            PayLine("The shop gets", "at least ${formatUsdc(q.minOut)} USDC")
            PayLine("Fair price", "within 3% of CoinGecko")
            // The pool depth still gates the swap (the referee); its figure is
            // CoinGecko's reserve for one pool and can read absurdly large, so
            // it is not shown.
            PayLine("Pool depth", "checked")
        }
        Spacer(Modifier.height(4.dp))
        Text("Price and token scan by CoinGecko · dry-run on Solana before your wallet signs", style = Type.Caption)
    }
}

/** Base units as a short decimal: up to 4 significant digits after the point. */
private fun tokenAmount(raw: Long, decimals: Int): String {
    val v = java.math.BigDecimal.valueOf(raw).movePointLeft(decimals)
    val s = if (v >= java.math.BigDecimal.ONE) v.setScale(minOf(decimals, 2), java.math.RoundingMode.UP)
    else v.round(java.math.MathContext(4, java.math.RoundingMode.UP))
    return s.stripTrailingZeros().toPlainString()
}

/** The smallest Private payment whose payout (after both fees) is at least [want]. */
private fun grossUp(want: Long, q: Payer.Quote): Long {
    val keep = 10_000L - q.bps
    var v = q.relayerFee + (want * 10_000L + keep - 1) / keep
    while (q.receives(v) < want) v++
    return v
}

@Composable
private fun PayLine(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, style = Type.Caption, modifier = Modifier.weight(1f))
        Text(value, style = Type.Body)
    }
}

@Composable
private fun RouteOption(selected: Boolean, title: String, icon: Int, line: String, selectedFill: androidx.compose.ui.graphics.Color, onSelect: () -> Unit) {
    val fill by animateColorAsState(if (selected) selectedFill else Noir.Night, tween(220), label = "route")
    val shape = RoundedCornerShape(18.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(fill).border(1.dp, if (selected) fill else Noir.Seam, shape)
            .selectable(selected, role = Role.RadioButton, onClick = onSelect).padding(18.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Box(
            Modifier.padding(top = 3.dp).size(18.dp).clip(CircleShape).border(1.5.dp, if (selected) Noir.Glow else Noir.Ash, CircleShape),
            contentAlignment = Alignment.Center,
        ) { if (selected) Box(Modifier.size(8.dp).clip(CircleShape).background(Noir.Glow)) }
        Spacer(Modifier.width(14.dp))
        Column {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = Type.Body)
                Spacer(Modifier.width(8.dp))
                Image(painterResource(icon), null, Modifier.size(16.dp), colorFilter = ColorFilter.tint(if (selected) Noir.Glow else Noir.Ash))
            }
            Spacer(Modifier.height(2.dp))
            Text(line, style = Type.Caption.copy(color = if (selected) Noir.Bone.copy(alpha = 0.72f) else Noir.Ash))
        }
    }
}
