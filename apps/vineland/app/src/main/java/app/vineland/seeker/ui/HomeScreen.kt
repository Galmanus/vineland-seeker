package app.vineland.seeker.ui

import android.view.HapticFeedbackConstants
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.BlurredEdgeTreatment
import androidx.compose.ui.draw.blur
import androidx.compose.ui.draw.clip
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.foundation.border
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.produceState
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.Image
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import app.vineland.seeker.R
import app.vineland.seeker.data.Entry
import app.vineland.seeker.data.Peg
import app.vineland.seeker.data.PriceTable
import app.vineland.seeker.data.formatSol
import app.vineland.seeker.data.formatUsdc
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** What Home knows; null means still loading. */
data class HomeState(
    val address: String,
    val privateMicro: Long?,
    val lamports: Long?,
    val poolLive: Boolean?,
    val notesError: String?,
    val netError: String?,
    /** A confirmed note the pool's tree has not folded yet: it can't be spent until it is. */
    val unfolded: Boolean = false,
    val finishing: Boolean = false,
    val finishError: String? = null,
    /** Public, like the vault itself; null while the relayer is unreached. */
    val fastMicro: Long? = null,
    /** The largest spendable note: Move to Fast moves it whole. */
    val largestNote: Long? = null,
    val prices: PriceTable? = null,
    val activity: List<Entry> = emptyList(),
    /** The currency USDC is shown in (ISO 4217, lowercase); null: none chosen yet. */
    val currency: String? = null,
    /** Starter funds: null idle, "" asking, else what happened. */
    val starter: String? = null,
    /** The Seeker Genesis Token this wallet holds on mainnet (member number), if any. */
    val genesis: Long? = null,
    /** The last starter request failed: it can be asked again. */
    val starterFailed: Boolean = false,
)

@Composable
fun HomeScreen(
    s: HomeState,
    onReveal: (Boolean) -> Unit,
    onPay: () -> Unit,
    onShield: () -> Unit,
    onFinish: () -> Unit,
    onMoveToFast: () -> Unit,
    onTestProof: () -> Unit,
    onRetry: () -> Unit,
    onCopyAddress: () -> Unit,
    onOpenTx: (String) -> Unit,
    onNextCurrency: () -> Unit,
    onTap: () -> Unit,
    onCharge: () -> Unit,
    onDisconnect: () -> Unit,
    onStarter: () -> Unit = {},
    /** Send a balance to the connected wallet: Fast or Private. */
    onWithdraw: (SendRoute) -> Unit = {},
    /** Agent allowance: let an AI agent pay from Fast, within Falcon-signed rules. */
    onAgent: () -> Unit = {},
) {
    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 24.dp, vertical = 12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Mark(Modifier.size(25.dp, 20.dp))
            Spacer(Modifier.width(8.dp))
            Text("vineland", style = Type.Wordmark.copy(fontSize = Type.Title.fontSize))
            Spacer(Modifier.width(10.dp))
            // Test money: a judge must know it before tapping anything.
            Text(
                "Devnet", style = Type.Caption.copy(fontSize = 12.sp),
                modifier = Modifier.border(1.dp, Noir.Ash.copy(alpha = 0.5f), RoundedCornerShape(50)).padding(horizontal = 8.dp, vertical = 2.dp),
            )
            Spacer(Modifier.weight(1f))
            WalletChip(s.address, s.lamports, s.genesis, onCopyAddress, onShield, onTestProof, onDisconnect, onAgent)
        }

        Spacer(Modifier.height(36.dp))
        Row(verticalAlignment = Alignment.Top) {
            var privateMenu by remember { mutableStateOf(false) }
            var fastMenu by remember { mutableStateOf(false) }
            val note = s.largestNote ?: 0L
            Box(Modifier.weight(1.2f)) {
                Column {
                    Text("Private balance", style = Type.Caption)
                    Spacer(Modifier.height(4.dp))
                    HiddenBalance(s.privateMicro, onReveal, onTap = { privateMenu = true })
                }
                DropdownMenu(privateMenu, { privateMenu = false }, containerColor = Noir.Seam) {
                    DropdownMenuItem({ Text("Shield more USDC", style = Type.Body) }, { privateMenu = false; onShield() })
                    DropdownMenuItem(
                        { Text(if (note > 0) "Move ${formatUsdc(note)} USDC to Fast" else "Move to Fast: no note ready", style = Type.Body) },
                        { privateMenu = false; onMoveToFast() }, enabled = note > 0 && !s.unfolded,
                    )
                    DropdownMenuItem(
                        { Text(if (note > 0) "Send to my wallet, privately" else "Send to my wallet: nothing to send", style = Type.Body) },
                        { privateMenu = false; onWithdraw(SendRoute.Private) }, enabled = note > 0 && !s.unfolded,
                    )
                }
            }
            Spacer(Modifier.width(12.dp))
            Box(Modifier.weight(1f)) {
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(role = Role.Button) { fastMenu = true },
                horizontalAlignment = Alignment.End,
            ) {
                Text("Fast vault", style = Type.Caption)
                Spacer(Modifier.height(4.dp))
                Row(verticalAlignment = Alignment.Bottom) {
                    Text(s.fastMicro?.let { formatUsdc(it) } ?: "…", style = Balance)
                    Spacer(Modifier.width(6.dp))
                    Text("USDC", style = Type.Caption, modifier = Modifier.padding(bottom = 6.dp))
                }
                Spacer(Modifier.height(6.dp))
                Text("Public on Solana", style = Type.Caption)
            }
            DropdownMenu(fastMenu, { fastMenu = false }, containerColor = Noir.Seam) {
                DropdownMenuItem(
                    { Text(if ((s.fastMicro ?: 0L) > 0) "Send to my wallet" else "Send to my wallet: vault empty", style = Type.Body) },
                    { fastMenu = false; onWithdraw(SendRoute.Fast) }, enabled = (s.fastMicro ?: 0L) > 0,
                )
                DropdownMenuItem(
                    { Text(if (note > 0) "Top up: move ${formatUsdc(note)} USDC from Private" else "Top up: shield USDC first", style = Type.Body) },
                    { fastMenu = false; if (note > 0) onMoveToFast() else onShield() }, enabled = !s.unfolded,
                )
                DropdownMenuItem({ Text("Let an AI agent pay", style = Type.Body) }, { fastMenu = false; onAgent() })
            }
            }
        }
        if (s.notesError != null) Text(s.notesError, style = Type.Caption.copy(color = Noir.Bone))

        if (s.unfolded) {
            Spacer(Modifier.height(16.dp))
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    s.finishError ?: "One more approval files your note in the pool's tree. No money moves.",
                    style = Type.Caption, modifier = Modifier.weight(1f),
                )
                TextAction(if (s.finishing) "Finishing…" else "Finish shielding", { if (!s.finishing) onFinish() })
            }
        }

        Spacer(Modifier.height(28.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            ActionTile(R.drawable.ic_tap, "Tap to pay", enabled = true, onClick = onTap, modifier = Modifier.weight(1f))
            ActionTile(R.drawable.ic_charge, "Charge", enabled = true, onClick = onCharge, modifier = Modifier.weight(1f))
            ActionTile(R.drawable.ic_shield, "Shield", enabled = s.poolLive != false, onClick = onShield, modifier = Modifier.weight(1f))
        }

        Spacer(Modifier.height(12.dp))
        Column(Modifier.fillMaxWidth().clip(CardShape).background(Noir.Seam).padding(horizontal = 18.dp, vertical = 14.dp)) {
            PriceStrip(s.prices, s.currency, onNextCurrency)
        }
        if (s.netError != null) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(s.netError, style = Type.Caption, modifier = Modifier.weight(1f))
                TextAction("Try again", onRetry)
            }
        }

        Spacer(Modifier.height(12.dp))
        // The card is as tall as its rows; past the free space it scrolls.
        Box(Modifier.weight(1f).fillMaxWidth()) {
        Column(
            Modifier.fillMaxWidth().clip(CardShape).background(Noir.Seam)
                .verticalScroll(rememberScrollState()).padding(horizontal = 18.dp, vertical = 14.dp),
        ) {
            Text("Activity", style = Type.Body)
            Spacer(Modifier.height(4.dp))
            if (s.activity.isEmpty()) {
                Text(
                    if ((s.privateMicro ?: 0L) == 0L && (s.fastMicro ?: 0L) == 0L) "Nothing yet. Shield USDC from your wallet to start."
                    else "Nothing on this phone yet.",
                    style = Type.Body.copy(color = Noir.Ash), modifier = Modifier.padding(vertical = 10.dp),
                )
                // An empty devnet wallet (a judge's): the relayer sends test SOL and USDC once.
                if (s.lamports == 0L && (s.privateMicro ?: 0L) == 0L && (s.fastMicro ?: 0L) == 0L) {
                    Text(
                        when (s.starter) {
                            null -> "Your wallet is empty on devnet. Get free test funds to try it: SOL for fees, USDC in your wallet and a little in Fast to pay right away."
                            "" -> "Sending test funds to your wallet…"
                            else -> s.starter
                        },
                        style = Type.Caption, modifier = Modifier.padding(bottom = 6.dp),
                    )
                    if (s.starter == null) TextAction("Get test funds", onStarter)
                    else if (s.starterFailed) TextAction("Try again", onStarter)
                } else if (s.poolLive == true && (s.privateMicro ?: 0L) == 0L) TextAction("Shield USDC", onShield)
            }
            for (e in s.activity) ActivityRow(e, onOpenTx)
        }
        }

        Spacer(Modifier.height(12.dp))
        GoldButton("Pay", onPay)
    }
}

private val Balance = Type.Display.copy(fontSize = 34.sp, lineHeight = 40.sp, letterSpacing = (-0.8).sp)

/** A filled action: icon over its name, dimmed when it can't run. */
@Composable
private fun ActionTile(icon: Int, title: String, enabled: Boolean, onClick: () -> Unit, modifier: Modifier = Modifier) {
    val tint = if (enabled) Noir.Bone else Noir.Ash.copy(alpha = 0.6f)
    Column(
        modifier.height(88.dp).clip(CardShape).background(Noir.Seam)
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick).padding(horizontal = 8.dp),
        verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Image(painterResource(icon), null, Modifier.size(24.dp), colorFilter = ColorFilter.tint(tint))
        Spacer(Modifier.height(8.dp))
        Text(title, style = Type.Caption.copy(color = tint, fontSize = 14.sp), textAlign = TextAlign.Center, maxLines = 1)
    }
}

/**
 * USDC in a local currency (tap for the next one in the basket), CoinGecko's
 * attribution and the price's age. The peg is only shown when it is not
 * holding; payments check it either way.
 */
@Composable
private fun PriceStrip(t: PriceTable?, currency: String?, onNext: () -> Unit) {
    val now by produceState(System.currentTimeMillis()) { while (true) { delay(10_000); value = System.currentTimeMillis() } }
    if (t == null) {
        Text("Prices unavailable: the relayer didn't answer.", style = Type.Caption)
        return
    }
    val cur = currency ?: t.choices().firstOrNull() ?: return
    val peg = t.peg(now)
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable(role = Role.Button, onClick = onNext),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text("1 USDC", style = Type.Body.copy(color = Noir.Ash))
        Spacer(Modifier.width(10.dp))
        Text(t.formatOneUsdc(cur) ?: "…", style = Type.Figure)
        Spacer(Modifier.width(8.dp))
        Text(cur.uppercase(), style = Type.Caption)
        Spacer(Modifier.weight(1f))
        if (peg != Peg.Ok) Text(
            when (peg) {
                Peg.Warn -> "USDC drifting off $1"
                Peg.Off -> "USDC off $1: payments paused"
                else -> "Price too old: payments paused"
            },
            style = Type.Caption.copy(color = Noir.Gold),
        )
    }
    Spacer(Modifier.height(2.dp))
    Text("${t.attribution} · ${ago(t.ageS(now) * 1000)}", style = Type.Caption)
}

@Composable
private fun ActivityRow(e: Entry, onOpenTx: (String) -> Unit) {
    // Icon, title, detail, sign: money out of this phone's balances is "−",
    // into them "+"; a move between them is unsigned.
    data class Look(val icon: Int, val title: String, val sub: String, val sign: String, val gold: Boolean)
    val l = when (e.kind) {
        Entry.Kind.PaidPrivate -> Look(R.drawable.ic_send, "Paid privately", "Hid among ${e.setSize} deposits", "−", true)
        Entry.Kind.PaidFast -> Look(R.drawable.ic_send, "Paid with Fast", "One transaction", "−", false)
        Entry.Kind.Moved -> Look(R.drawable.ic_bolt, "Moved to Fast", "Left the pool privately", "", true)
        Entry.Kind.Shielded -> Look(R.drawable.ic_shield, "Shielded", "From your wallet", "+", true)
        Entry.Kind.Received -> Look(R.drawable.ic_charge, "Charged", "Tapped by NFC", "+", false)
        Entry.Kind.ToWallet -> Look(R.drawable.ic_send, "Sent to your wallet", if (e.note == "private") "Out of the pool, privately" else "From Fast", "−", e.note == "private")
        Entry.Kind.PaidToken -> Look(R.drawable.ic_send, "Paid with ${e.note.ifEmpty { "a token" }}", "From your wallet · mainnet", "−", false)
    }
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
            .clickable(enabled = e.sig.isNotEmpty(), role = Role.Button) { onOpenTx(if (e.kind == Entry.Kind.PaidToken) "${e.sig}?mainnet" else e.sig) }.padding(vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(40.dp).clip(CircleShape).background(Noir.Night), contentAlignment = Alignment.Center) {
            Image(painterResource(l.icon), null, Modifier.size(18.dp), colorFilter = ColorFilter.tint(if (l.gold) Noir.Gold else Noir.Bone))
        }
        Spacer(Modifier.width(14.dp))
        Column(Modifier.weight(1f)) {
            Text(l.title, style = Type.Body)
            Text(l.sub, style = Type.Caption, maxLines = 1)
        }
        Column(horizontalAlignment = Alignment.End) {
            Text("${l.sign}${formatUsdc(e.micro)} USDC", style = Type.Figure)
            Text(stamp(e.atMs), style = Type.Caption)
        }
    }
}

/** "9 Dec, 18:34" in this phone's locale. */
private fun stamp(ms: Long): String =
    java.text.SimpleDateFormat("d MMM, HH:mm", java.util.Locale.getDefault()).format(java.util.Date(ms))

private fun ago(ms: Long): String {
    val s = ms / 1000
    return when {
        s < 60 -> "just now"
        s < 3_600 -> "${s / 60} min ago"
        s < 86_400 -> "${s / 3_600} h ago"
        else -> "${s / 86_400} d ago"
    }
}

/**
 * The balance is veiled until held. The veil is a fixed placeholder, blurred,
 * never the real figure blurred: a blurred number still leaks its length.
 * While it is showing, [onReveal] (true) lets the window block screenshots.
 */
@Composable
private fun HiddenBalance(micro: Long?, onReveal: (Boolean) -> Unit, onTap: () -> Unit = {}) {
    var shown by remember { mutableStateOf(false) }
    // A hold that revealed the balance must not also count as a tap on release.
    var held by remember { mutableStateOf(false) }
    val view = LocalView.current
    val blur by animateDpAsState(if (shown) 0.dp else 22.dp, if (shown) tween(260) else snap(), label = "veil")
    Column(
        Modifier.fillMaxWidth()
            .semantics { contentDescription = if (shown && micro != null) "${formatUsdc(micro)} USDC" else "Private balance hidden. Touch and hold to see it." }
            .pointerInput(Unit) {
                detectTapGestures(onTap = { if (!held) onTap() }, onPress = {
                    held = false
                    coroutineScope {
                        val reveal = launch {
                            delay(180)
                            held = true
                            shown = true
                            onReveal(true)
                            view.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                        }
                        tryAwaitRelease()
                        reveal.cancel()
                        if (shown) {
                            shown = false
                            onReveal(false)
                            view.performHapticFeedback(HapticFeedbackConstants.CLOCK_TICK)
                        }
                    }
                })
            },
    ) {
        Row(verticalAlignment = Alignment.Bottom) {
            Text(
                if (shown && micro != null) formatUsdc(micro) else "0,000.00",
                style = Balance,
                modifier = Modifier.blur(blur, BlurredEdgeTreatment.Unbounded),
            )
            Spacer(Modifier.width(10.dp))
            Text("USDC", style = Type.Caption, modifier = Modifier.padding(bottom = 6.dp))
        }
        Spacer(Modifier.height(6.dp))
        Text(if (shown) "Release to hide" else "Hold to see · tap for actions", style = Type.Caption)
    }
}

@Composable
private fun WalletChip(address: String, lamports: Long?, genesis: Long?, onCopy: () -> Unit, onShield: () -> Unit, onTestProof: () -> Unit, onDisconnect: () -> Unit, onAgent: () -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        Box(
            Modifier.clip(RoundedCornerShape(50)).background(Noir.Seam).clickable { open = true }
                .padding(horizontal = 14.dp, vertical = 8.dp),
        ) { Text(shortAddress(address), style = Type.Caption.copy(color = Noir.Bone, fontFeatureSettings = "tnum")) }
        DropdownMenu(open, { open = false }, containerColor = Noir.Seam) {
            DropdownMenuItem({ Text("Wallet: ${lamports?.let { formatSol(it) } ?: "…"} SOL on devnet", style = Type.Caption) }, {}, enabled = false)
            if (genesis != null) DropdownMenuItem({ Text("Seeker Genesis #$genesis · shops you charge show as verified", style = Type.Caption.copy(color = Noir.Gold)) }, {}, enabled = false)
            DropdownMenuItem({ Text("Shield USDC", style = Type.Body) }, { open = false; onShield() })
            DropdownMenuItem({ Text("Agent allowance", style = Type.Body) }, { open = false; onAgent() })
            DropdownMenuItem({ Text("Watch this phone make a proof", style = Type.Body) }, { open = false; onTestProof() })
            DropdownMenuItem({ Text("Copy address", style = Type.Body) }, { open = false; onCopy() })
            DropdownMenuItem({ Text("Disconnect", style = Type.Body) }, { open = false; onDisconnect() })
        }
    }
}
