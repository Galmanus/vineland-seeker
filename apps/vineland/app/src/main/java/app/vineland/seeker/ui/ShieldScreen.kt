package app.vineland.seeker.ui

import android.view.HapticFeedbackConstants
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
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
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import app.vineland.seeker.Native
import app.vineland.seeker.data.Devnet
import app.vineland.seeker.data.MICRO_PER_USDC
import app.vineland.seeker.data.Shielder
import app.vineland.seeker.data.formatSol
import app.vineland.seeker.data.formatUsdc
import app.vineland.seeker.data.parseUsdc
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.Dispatchers
import app.vineland.seeker.data.Relayer

/** The dev relayer's fee, assumed when the relayer can't be asked. */
private const val ASSUMED_RELAYER_FEE = 100_000L

/**
 * What the wallet pays besides the USDC: the LeafRecord's rent
 * ((77 + 128) bytes x 6,960 lamports) and four signatures at 5,000.
 */
private const val SHIELD_LAMPORTS = (77 + 128) * 6_960L + 4 * 5_000L

/**
 * Shield: USDC from the person's wallet into the private pool. The form asks
 * one thing (how much); the run shows the sphere forming while the wallet
 * signs, devnet confirms and the note is filed in the pool's tree.
 */
@Composable
fun ShieldScreen(owner: String, listSize: Int, shielder: Shielder, onBack: () -> Unit, onShielded: (Long) -> Unit) {
    var usdc by remember { mutableStateOf<Long?>(null) }
    var lamports by remember { mutableStateOf<Long?>(null) }
    var readError by remember { mutableStateOf<String?>(null) }
    // The smallest note that can be paid out later (devnet 09/12: two 10 USDC
    // notes shielded at the pool's minimum could never leave it).
    var minMicro by remember { mutableStateOf<Long?>(null) }
    var amount by rememberSaveable { mutableStateOf("") }
    var step by remember { mutableStateOf<Shielder.Step?>(null) }
    var result by remember { mutableStateOf<Shielder.Result?>(null) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(owner) {
        runCatching {
            usdc = Devnet.tokenMicro(Native.address("ata", owner, Devnet.USDC_MINT, 0))
            lamports = Devnet.lamports(owner)
            val pool = Devnet.accountData(Devnet.POOL) ?: error("no pool")
            val fee = runCatching { Relayer.info().fee }.getOrDefault(ASSUMED_RELAYER_FEE)
            val m = withContext(Dispatchers.Default) { Native.minNote(pool, fee) }
            check(m > 0)
            minMicro = (m + 9_999) / 10_000 * 10_000
        }.onFailure { readError = "Devnet didn't answer." }
    }

    if (step != null || result != null) {
        ShieldRun(step, result, onDone = { val done = result as? Shielder.Result.Done; if (done != null) onShielded(done.micro) else { step = null; result = null } })
        return
    }

    val micro = parseUsdc(amount)
    val blocked: String? = when {
        readError != null -> readError
        usdc == null || lamports == null || minMicro == null -> "Reading your wallet…"
        micro == null || micro == 0L -> if (amount.isBlank()) null else "Enter an amount like 25 or 25.50."
        micro < minMicro!! -> "Shielding starts at ${formatUsdc(minMicro!!)} USDC, so the payment out still clears the pool's minimum after fees."
        micro > usdc!! -> if (usdc == 0L) "Your wallet has no devnet USDC. Get some at faucet.circle.com, network Solana Devnet."
            else "Your wallet has ${formatUsdc(usdc!!)} USDC."
        lamports!! < SHIELD_LAMPORTS * 2 -> "Your wallet needs a little devnet SOL for the network cost. Get some at faucet.solana.com."
        else -> null
    }
    val ready = blocked == null && micro != null && micro > 0

    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).imePadding()
            .padding(horizontal = 24.dp, vertical = 8.dp),
    ) {
        TextAction("Back", onBack)
        Column(Modifier.weight(1f).verticalScroll(rememberScrollState())) {
            Spacer(Modifier.height(20.dp))
            Text("Shield", style = Type.Title)
            Spacer(Modifier.height(8.dp))
            Text("Move USDC from your wallet into the private pool. Once it's in, only this phone can spend it.", style = Type.Body.copy(color = Noir.Ash))
            Spacer(Modifier.height(32.dp))

            Text("Amount", style = Type.Caption)
            Row(verticalAlignment = Alignment.Bottom) {
                BasicTextField(
                    amount, { v -> if (v.length <= 16 && v.all { it.isDigit() || it == '.' || it == ',' }) amount = v },
                    textStyle = Type.Display, cursorBrush = SolidColor(Noir.Bone), singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal, imeAction = ImeAction.Done),
                    modifier = Modifier.width(IntrinsicSize.Min).widthIn(min = 34.dp),
                    decorationBox = { inner -> Box { if (amount.isEmpty()) Text("0", style = Type.Display.copy(color = Noir.Seam)); inner() } },
                )
                Spacer(Modifier.width(10.dp))
                Text("USDC", style = Type.Title.copy(color = Noir.Ash), modifier = Modifier.padding(bottom = 9.dp))
            }
            if (usdc != null && minMicro != null && usdc!! >= minMicro!!) {
                TextAction("Use all ${formatUsdc(usdc!!)}", { amount = formatUsdc(usdc!!).replace(",", "") })
            }

            Spacer(Modifier.height(28.dp))
            Column(Modifier.card()) {
                Line("In your wallet on devnet", usdc?.let { "${formatUsdc(it)} USDC" } ?: "…")
                Line("Network cost", "about ${formatSol(SHIELD_LAMPORTS)} SOL")
                Line("Screening", "Not on the pool's list of %,d addresses".format(listSize))
            }
            Spacer(Modifier.height(16.dp))
            Text(
                "Your wallet asks twice: once to move the USDC, once to file it in the pool's tree. The second moves no money.",
                style = Type.Caption,
            )
            Spacer(Modifier.height(24.dp))
        }
        if (blocked != null) {
            Text(blocked, style = Type.Caption)
            Spacer(Modifier.height(10.dp))
        }
        GoldButton(
            if (micro != null && micro > 0) "Shield ${formatUsdc(micro)} USDC" else "Shield",
            {
                val m = micro ?: return@GoldButton
                scope.launch { result = shielder.shield(owner, m) { step = it } }
            },
            enabled = ready,
        )
        Spacer(Modifier.height(8.dp))
    }
}

@Composable
private fun Line(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 7.dp), verticalAlignment = Alignment.CenterVertically) {
        // The label never wraps; a long value wraps under itself instead.
        Text(label, style = Type.Caption, maxLines = 1, softWrap = false)
        Text(
            value, style = Type.Body, textAlign = TextAlign.End,
            modifier = Modifier.weight(1f).padding(start = 16.dp),
        )
    }
}

/** The run: the sphere's chords close step by step, the core lights on Done. */
@Composable
private fun ShieldRun(step: Shielder.Step?, result: Shielder.Result?, onDone: () -> Unit) {
    val progress = remember { Animatable(0f) }
    val core = remember { Animatable(0f) }
    val view = LocalView.current
    val target = when {
        result is Shielder.Result.Done -> 1f
        result != null -> progress.value
        else -> when (step) {
            Shielder.Step.Checking -> 0.14f
            Shielder.Step.ApproveDeposit -> 0.3f
            Shielder.Step.Landing -> 0.52f
            Shielder.Step.ApproveFold -> 0.68f
            Shielder.Step.Folding, null -> 0.84f
        }
    }
    LaunchedEffect(target) { progress.animateTo(target, tween(900, easing = FastOutSlowInEasing)) }
    LaunchedEffect(result) {
        when (result) {
            is Shielder.Result.Done -> {
                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                core.animateTo(1f, tween(240))
                core.animateTo(0.55f, tween(900))
            }
            is Shielder.Result.Failed -> view.performHapticFeedback(HapticFeedbackConstants.REJECT)
            null -> {}
        }
    }

    val (title, line) = when (result) {
        is Shielder.Result.Done -> "${formatUsdc(result.micro)} USDC is private" to
            if (result.folded) "Only this phone can spend it. Hold your balance on Home to see it."
            else "It's in the pool. Tap Finish shielding on Home to file it in the tree; until then it can't be spent."
        is Shielder.Result.Failed -> "Shield stopped" to result.reason
        null -> when (step) {
            Shielder.Step.Checking -> "Checking the sanctions list" to "Your address against the list the pool published."
            Shielder.Step.ApproveDeposit -> "Approve in your wallet" to "First signature: move the USDC into the pool."
            Shielder.Step.Landing -> "Landing on devnet" to "Waiting for the deposit to confirm."
            Shielder.Step.ApproveFold -> "One more approval" to "Second signature: file your note in the pool's tree. No money moves."
            Shielder.Step.Folding, null -> "Filing your note" to "Folding it into the pool's tree."
        }
    }

    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 28.dp, vertical = 16.dp),
    ) {
        Spacer(Modifier.weight(1f))
        Sphere(progress.value, Modifier.fillMaxWidth().aspectRatio(1f), spin = true, core = core.value)
        Spacer(Modifier.height(28.dp))
        AnimatedContent(title to line, transitionSpec = { fadeIn(tween(300)) togetherWith fadeOut(tween(150)) }, label = "step") { (t, l) ->
            Column {
                Text(t, style = Type.Title)
                Spacer(Modifier.height(8.dp))
                Text(l, style = Type.Body.copy(color = Noir.Ash))
            }
        }
        Spacer(Modifier.weight(1f))
        GoldButton(if (result is Shielder.Result.Failed) "Back" else "Done", onDone, enabled = result != null)
    }
}
