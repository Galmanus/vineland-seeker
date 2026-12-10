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
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.Alignment
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import app.vineland.seeker.Native
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray

/** One run of the on-device prover, as vineland-core reports it. */
data class ProofRun(val provingMs: Long, val verified: Boolean, val bytes: Int)

fun parseProofRun(raw: String): ProofRun? = runCatching {
    val r = JSONArray(raw).getJSONObject(0)
    ProofRun(r.getLong("total_ms"), r.getBoolean("verified"), r.getInt("transfer_bytes") + r.getInt("membership_bytes"))
}.getOrNull()

/**
 * The prover is one native call that reports nothing until it returns, so
 * the sphere shows phases, not a percentage: stars and chords while the
 * phone works, then the spokes close on the core only when the proof is
 * back and verified.
 *
 * Today this proves a sample note (vineland-core bench witness): the same
 * circuits and parameters as a Private payment, but no money moves.
 */
@Composable
fun ProvingScreen(onDone: () -> Unit) {
    var run by remember { mutableStateOf<ProofRun?>(null) }
    var failed by remember { mutableStateOf<String?>(null) }
    val progress = remember { Animatable(0f) }
    val core = remember { Animatable(0f) }
    val view = LocalView.current

    LaunchedEffect(Unit) { progress.animateTo(0.84f, tween(1_900, easing = FastOutSlowInEasing)) }
    LaunchedEffect(Unit) {
        val raw = withContext(Dispatchers.Default) { Native.benchProve(1) }
        val r = parseProofRun(raw)
        if (r == null || !r.verified) {
            failed = if (r == null) "The prover returned an error: $raw" else "The proof did not verify on this phone."
            view.performHapticFeedback(HapticFeedbackConstants.REJECT)
        } else {
            run = r
            progress.animateTo(1f, tween(560, easing = FastOutSlowInEasing))
            view.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
            core.animateTo(1f, tween(240))
            core.animateTo(0.55f, tween(900))
        }
    }

    val phase = when { failed != null -> 2; run != null -> 1; else -> 0 }
    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 28.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.weight(1f))
        Sphere(progress.value, Modifier.fillMaxWidth().aspectRatio(1f), spin = true, core = core.value)
        Spacer(Modifier.height(28.dp))
        AnimatedContent(phase, transitionSpec = { fadeIn(tween(300)) togetherWith fadeOut(tween(150)) }, label = "phase") { p ->
            Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
                when (p) {
                    0 -> {
                        Text("Proving on this phone", style = Type.Title, textAlign = TextAlign.Center)
                        Spacer(Modifier.height(8.dp))
                        Text("The note's secret stays here. Only the proof would leave.", style = Type.Body.copy(color = Noir.Ash), textAlign = TextAlign.Center)
                    }
                    1 -> {
                        val r = run!!
                        Text("Proof ready", style = Type.Title, textAlign = TextAlign.Center)
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "Made in %.2f s and checked on this phone. %d KB, the size the relayer receives."
                                .format(java.util.Locale.US, r.provingMs / 1000.0, r.bytes / 1000),
                            style = Type.Body.copy(color = Noir.Ash), textAlign = TextAlign.Center,
                        )
                    }
                    else -> {
                        Text("The prover stopped", style = Type.Title, textAlign = TextAlign.Center)
                        Spacer(Modifier.height(8.dp))
                        Text(failed ?: "", style = Type.Body.copy(color = Noir.Ash), textAlign = TextAlign.Center)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text("This is a sample note, so no money moves.", style = Type.Caption, textAlign = TextAlign.Center)
            }
        }
        Spacer(Modifier.weight(1f))
        GoldButton("Done", onDone, enabled = phase != 0)
    }
}
