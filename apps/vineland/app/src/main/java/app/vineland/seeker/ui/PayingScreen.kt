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
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.platform.LocalView
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.width
import androidx.compose.ui.Alignment
import androidx.compose.ui.unit.dp
import app.vineland.seeker.data.Payer
import app.vineland.seeker.data.formatUsdc

/** What is in flight: a Private payment, a Fast one, or a note moving to Fast. */
enum class PayKind { Private, Fast, Move, Token }

/**
 * A Private payment in flight. The proof is one native call (phases, no
 * percentage); after that the sphere follows the relayer's real count of
 * transactions landed on Solana, and the core lights when it is paid.
 */
@Composable
fun PayingScreen(kind: PayKind, progress: Payer.Progress?, result: Payer.Result?, onDone: () -> Unit) {
    val sphere = remember { Animatable(0f) }
    val core = remember { Animatable(0f) }
    val view = LocalView.current
    val target = when {
        result is Payer.Result.Paid -> 1f
        result != null -> sphere.value
        progress is Payer.Progress.Relaying -> 0.2f + 0.72f * progress.done / progress.total.coerceAtLeast(1)
        else -> 0.18f
    }
    LaunchedEffect(target) { sphere.animateTo(target, tween(if (progress is Payer.Progress.Relaying) 700 else 2_200, easing = FastOutSlowInEasing)) }
    LaunchedEffect(result) {
        when (result) {
            is Payer.Result.Paid -> {
                view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                core.animateTo(1f, tween(240))
                core.animateTo(0.55f, tween(900))
            }
            is Payer.Result.Failed -> view.performHapticFeedback(HapticFeedbackConstants.REJECT)
            null -> {}
        }
    }
    val (title, line) = when (result) {
        is Payer.Result.Paid -> when (kind) {
            PayKind.Private -> "Paid privately" to
                "They receive ${formatUsdc(result.receives)} USDC. Your payment hid among ${result.setSize} deposits behind a post-quantum proof; nobody can tell which one paid."
            PayKind.Fast -> "Paid" to
                "They receive ${formatUsdc(result.receives)} USDC, in one transaction signed on this phone with Falcon, a post-quantum signature."
            PayKind.Move -> "Moved to Fast" to
                "${formatUsdc(result.receives)} USDC is in your Fast vault. It left the pool privately, hidden among ${result.setSize} deposits."
            PayKind.Token -> "Paid" to
                "The shop got at least ${formatUsdc(result.receives)} USDC on Solana mainnet. Your wallet signed one swap; it is public."
        }
        is Payer.Result.Failed -> (if (kind == PayKind.Move) "Move stopped" else "Payment stopped") to result.reason
        null -> if (kind == PayKind.Token) "Checking, then your wallet signs" to
            "CoinGecko's price and a dry run on Solana come first. Your wallet only signs a swap that passed both."
        else if (kind == PayKind.Fast) "Signing on this phone" to "Your Falcon key never leaves it. The relayer sends one transaction." else when (progress) {
            is Payer.Progress.Relaying -> "Verifying on Solana" to
                "${progress.done} of ${progress.total} steps landed. The proof is checked on chain, piece by piece."
            Payer.Progress.Queued -> "Waiting for the relayer" to "It's finishing another payment first. Yours starts right after."
            else -> "Proving on this phone" to "Your note's secret stays here. Only the proof leaves."
        }
    }
    // The share of the relayer's transactions that have landed: a real count,
    // never a timer. Proving (seconds, one native call) shows no number.
    val percent: Int? = when {
        result is Payer.Result.Paid -> 100
        result != null -> null
        progress is Payer.Progress.Relaying -> (100 * progress.done / progress.total.coerceAtLeast(1)).coerceIn(0, 99)
        progress is Payer.Progress.Queued -> 0
        else -> null
    }
    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 28.dp, vertical = 16.dp),
        // The sphere sits on the screen's axis; the words under it follow it.
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.weight(1f))
        Sphere(sphere.value, Modifier.fillMaxWidth().aspectRatio(1f), spin = true, core = core.value)
        Spacer(Modifier.height(20.dp))
        if (percent != null) {
            Row(verticalAlignment = Alignment.Bottom) {
                Text("$percent", style = Type.Display)
                Spacer(Modifier.width(6.dp))
                Text("%", style = Type.Title.copy(color = Noir.Ash), modifier = Modifier.padding(bottom = 9.dp))
            }
            Spacer(Modifier.height(8.dp))
        }
        AnimatedContent(title, transitionSpec = { fadeIn(tween(300)) togetherWith fadeOut(tween(150)) }, label = "pay") { t ->
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                Text(t, style = Type.Title, textAlign = TextAlign.Center)
                Spacer(Modifier.height(8.dp))
                Text(line, style = Type.Body.copy(color = Noir.Ash), textAlign = TextAlign.Center)
            }
        }
        Spacer(Modifier.weight(1f))
        GoldButton(if (result is Payer.Result.Failed) "Back" else "Done", onDone, enabled = result != null)
    }
}
