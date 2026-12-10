package app.vineland.seeker.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import app.vineland.seeker.data.FastVault
import app.vineland.seeker.data.PriceTable
import app.vineland.seeker.data.Relayer
import app.vineland.seeker.data.formatFiat
import app.vineland.seeker.data.formatUsdc
import app.vineland.seeker.data.isAddress
import kotlinx.coroutines.launch

private const val DAY_S = 86_400L
/** What the demo button asks the agent to pay. */
private const val DEMO_MICRO = 1_000_000L

/**
 * Agent allowance: the person lets an AI agent pay from the Fast vault,
 * within rules Falcon-signed on this phone (a daily cap, one shop, an
 * expiry). vineland-pq checks them on every payment the agent makes; the
 * agent's own key can't widen them, and a revoke stops it on chain.
 */
@Composable
fun AgentScreen(
    fast: FastVault,
    prices: PriceTable?,
    currency: String?,
    /** The agent last granted from this phone, if any. */
    savedAgent: String?,
    onSaveAgent: (String) -> Unit,
    pasteText: () -> String?,
    onOpenTx: (String) -> Unit,
    onBack: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var demoAgent by remember { mutableStateOf<String?>(null) }
    var agent by remember { mutableStateOf(savedAgent ?: "") }
    var shop by remember { mutableStateOf("") }
    var fiat by remember { mutableStateOf("") }
    var days by remember { mutableIntStateOf(7) }
    var vault by remember { mutableStateOf<String?>(null) }
    var session by remember { mutableStateOf<Relayer.Session?>(null) }
    var busy by remember { mutableStateOf<String?>(null) }
    var said by remember { mutableStateOf<String?>(null) }
    var lastSig by remember { mutableStateOf<String?>(null) }
    var reload by remember { mutableIntStateOf(0) }

    LaunchedEffect(Unit) {
        demoAgent = Relayer.agent()
        if (agent.isEmpty()) demoAgent?.let { agent = it }
        vault = runCatching { fast.ensure().vault }.getOrNull()
    }
    LaunchedEffect(vault, agent, reload) {
        val v = vault
        session = if (v != null && isAddress(agent)) Relayer.session(v, agent) else null
        session?.providers?.firstOrNull()?.let { if (shop.isEmpty()) shop = it }
    }

    val cur = currency ?: prices?.choices()?.firstOrNull()
    val rate = cur?.let { prices?.usdcMicro?.get(it) }
    // The cap is signed in USDC; the person thinks in their own currency.
    val fiatCents = fiat.replace(",", ".").toBigDecimalOrNull()?.movePointRight(2)?.toLong()
    val capMicro = if (fiatCents != null && rate != null && rate > 0) fiatCents * 10_000_000_000L / rate else null
    val now = System.currentTimeMillis() / 1000
    val live = session?.let { !it.revoked && it.expiry > now }

    fun run(label: String, block: suspend () -> Result<String>) {
        if (busy != null) return
        busy = label
        said = null
        scope.launch {
            block().fold({ lastSig = it; said = null }, { said = it.message ?: "The relayer refused." })
            busy = null
            reload++
        }
    }

    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).imePadding()
            .padding(horizontal = 24.dp, vertical = 8.dp),
    ) {
        TextAction("Back", onBack)
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            Spacer(Modifier.height(20.dp))
            Text("Agent allowance", style = Type.Title)
            Spacer(Modifier.height(6.dp))
            Text(
                "Let an AI agent pay from your Fast vault, within rules you sign here with Falcon, a post-quantum signature. " +
                    "Solana checks them on every payment the agent makes. Revoke at any time.",
                style = Type.Body.copy(color = Noir.Ash),
            )

            Spacer(Modifier.height(24.dp))
            Text("Agent", style = Type.Caption)
            Spacer(Modifier.height(8.dp))
            AddressField(agent, "Agent's Solana address", { agent = it.trim() }, { pasteText()?.let { agent = it.trim() } })
            if (demoAgent != null && agent == demoAgent) {
                Spacer(Modifier.height(4.dp))
                Text("Vineland's demo agent: it pays only when you ask it below.", style = Type.Caption)
            }

            val s = session
            if (s != null) {
                Spacer(Modifier.height(20.dp))
                Column(Modifier.card()) {
                    Text(
                        when {
                            s.revoked -> "Revoked"
                            s.expiry <= now -> "Expired"
                            else -> "Active"
                        },
                        style = Type.Body.copy(color = if (live == true) Noir.Gold else Noir.Ash),
                    )
                    Spacer(Modifier.height(8.dp))
                    // A window that has run out starts again at the next payment.
                    val spent = if (now >= s.windowStart + s.window) 0L else s.spent
                    Line("Spent today", "${formatUsdc(spent)} of ${formatUsdc(s.cap)} USDC")
                    Line("Only to", s.providers.joinToString { shortAddress(it) })
                    Line("Until", java.text.SimpleDateFormat("d MMM, HH:mm", java.util.Locale.getDefault()).format(java.util.Date(s.expiry * 1000)))
                    Line("Enforced by", "vineland-pq on Solana")
                }
                if (live == true) {
                    Spacer(Modifier.height(12.dp))
                    if (agent == demoAgent) {
                        QuietButton(
                            if (busy == "pay") "Asking the agent…" else "Have the agent pay ${formatUsdc(DEMO_MICRO)} USDC",
                            { run("pay") { runCatching { Relayer.agentPay(vault!!, s.providers.first(), DEMO_MICRO) } } },
                            Modifier.fillMaxWidth(), enabled = busy == null && vault != null,
                        )
                        Spacer(Modifier.height(8.dp))
                    }
                    QuietButton(
                        if (busy == "revoke") "Revoking…" else "Revoke",
                        { run("revoke") { fast.revoke(agent) } },
                        Modifier.fillMaxWidth(), enabled = busy == null,
                    )
                }
            }

            if (live != true) {
                Spacer(Modifier.height(24.dp))
                Text("Up to, per day", style = Type.Caption)
                Row(verticalAlignment = Alignment.Bottom) {
                    BasicTextField(
                        fiat, onValueChange = { v -> if (v.length <= 9 && v.all { it.isDigit() || it == '.' || it == ',' }) fiat = v },
                        textStyle = Type.Display, cursorBrush = SolidColor(Noir.Bone), singleLine = true,
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal, imeAction = ImeAction.Next),
                        modifier = Modifier.width(IntrinsicSize.Min).widthIn(min = 34.dp),
                        decorationBox = { inner -> Box { if (fiat.isEmpty()) Text("0", style = Type.Display.copy(color = Noir.Seam)); inner() } },
                    )
                    Spacer(Modifier.width(10.dp))
                    Text((cur ?: "usd").uppercase(), style = Type.Title.copy(color = Noir.Ash), modifier = Modifier.padding(bottom = 9.dp))
                }
                Text(
                    if (capMicro != null && capMicro > 0) "Signed as ${formatUsdc(capMicro)} USDC · ${prices?.attribution ?: "Price data by CoinGecko"}"
                    else if (rate == null) "Prices aren't loaded yet."
                    else "The most the agent can pay in one day.",
                    style = Type.Caption,
                )

                Spacer(Modifier.height(20.dp))
                Text("Only to this shop", style = Type.Caption)
                Spacer(Modifier.height(8.dp))
                AddressField(shop, "Shop's Solana address", { shop = it.trim() }, { pasteText()?.let { shop = it.trim() } })

                Spacer(Modifier.height(20.dp))
                Text("For", style = Type.Caption)
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    for (d in listOf(1, 7, 30)) Chip(if (d == 1) "1 day" else "$d days", d == days) { days = d }
                }
            }
            if (lastSig != null) {
                Spacer(Modifier.height(16.dp))
                Text("On Solana: ${shortAddress(lastSig!!)}", style = Type.Caption.copy(color = Noir.Bone),
                    modifier = Modifier.clip(RoundedCornerShape(8.dp)).clickable(role = Role.Button) { onOpenTx(lastSig!!) }.padding(vertical = 4.dp))
            }
            Spacer(Modifier.height(24.dp))
        }

        val blocked = when {
            busy != null -> null
            live == true -> null
            !isAddress(agent) -> if (agent.isEmpty()) "Paste the agent's address." else "The agent's address isn't a Solana address."
            capMicro == null || capMicro <= 0 -> null
            !isAddress(shop) -> if (shop.isEmpty()) "Paste the shop the agent may pay." else "The shop's address isn't a Solana address."
            else -> null
        }
        val message = said ?: blocked
        if (message != null) {
            Text(message, style = Type.Caption.copy(color = if (said != null) Noir.Gold else Noir.Ash))
            Spacer(Modifier.height(10.dp))
        }
        if (live != true) {
            val ready = busy == null && isAddress(agent) && isAddress(shop) && capMicro != null && capMicro > 0
            GoldButton(
                if (busy == "grant") "Signing with Falcon…" else "Sign allowance",
                {
                    val cap = capMicro ?: return@GoldButton
                    val a = agent
                    run("grant") {
                        fast.grant(a, cap, DAY_S, now + days * DAY_S, listOf(shop)).onSuccess { onSaveAgent(a) }
                    }
                },
                enabled = ready,
            )
        }
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun AddressField(value: String, hint: String, onChange: (String) -> Unit, onPaste: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(Noir.Seam).padding(start = 16.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        BasicTextField(
            value, onValueChange = onChange, textStyle = Type.Body, cursorBrush = SolidColor(Noir.Bone), singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Ascii, imeAction = ImeAction.Done, autoCorrectEnabled = false),
            modifier = Modifier.weight(1f).padding(vertical = 16.dp),
            decorationBox = { inner -> Box { if (value.isEmpty()) Text(hint, style = Type.Body.copy(color = Noir.Ash)); inner() } },
        )
        TextAction("Paste", onPaste)
    }
}

@Composable
private fun Chip(text: String, selected: Boolean, onClick: () -> Unit) {
    Text(
        text, style = Type.Body.copy(color = if (selected) Noir.Night else Noir.Bone),
        modifier = Modifier.clip(RoundedCornerShape(50))
            .then(if (selected) Modifier.background(Noir.Gold) else Modifier.border(1.dp, Noir.Seam, RoundedCornerShape(50)))
            .clickable(role = Role.Button, onClick = onClick).padding(horizontal = 16.dp, vertical = 8.dp),
    )
}

@Composable
private fun Line(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
        Text(label, style = Type.Caption, modifier = Modifier.weight(1f))
        Text(value, style = Type.Figure)
    }
}
