package app.vineland.seeker.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.ui.Alignment
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import app.vineland.seeker.R

/** Waiting for a merchant's phone: the reader is on while this shows (and on Home and Pay). */
@Composable
fun TapScreen(nfcState: String?, error: String?, onPasteLink: () -> Unit, onBack: () -> Unit) {
    Column(
        Modifier.fillMaxSize().background(Noir.Night)
            .windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 24.dp, vertical = 8.dp),
    ) {
        TextAction("Back", onBack)
        Spacer(Modifier.weight(1f))
        Box(Modifier.size(96.dp).clip(CircleShape).background(Noir.Seam), contentAlignment = Alignment.Center) {
            Image(painterResource(R.drawable.ic_tap), null, Modifier.size(40.dp), colorFilter = ColorFilter.tint(Noir.Glow))
        }
        Spacer(Modifier.height(28.dp))
        Text("Hold the back of this phone to the merchant's", style = Type.Title)
        Spacer(Modifier.height(12.dp))
        Text(
            error ?: nfcState ?: "Their charge opens here, priced in your currency by CoinGecko. Nothing is paid until you confirm.",
            style = Type.Body.copy(color = if (error != null) Noir.Bone else Noir.Ash),
        )
        Spacer(Modifier.weight(1.4f))
        // One phone only, or the merchant sent the charge by message.
        QuietButton("Paste a charge link", onPasteLink)
        Spacer(Modifier.height(8.dp))
    }
}
