package app.vineland.seeker.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import app.vineland.seeker.R

@Composable
fun WelcomeScreen(connecting: Boolean, error: String?, onConnect: () -> Unit, onConnectOther: () -> Unit) {
    Box(Modifier.fillMaxSize().background(Noir.Night)) {
        Image(
            painterResource(R.drawable.allegory), contentDescription = null,
            modifier = Modifier.fillMaxWidth().fillMaxHeight(0.70f),
            contentScale = ContentScale.Crop, alignment = Alignment.TopCenter,
        )
        Box(
            Modifier.fillMaxWidth().fillMaxHeight(0.70f).background(
                Brush.verticalGradient(0f to Noir.Night.copy(alpha = 0.55f), 0.16f to Color.Transparent, 0.50f to Color.Transparent, 1f to Noir.Night),
            ),
        )
        Column(
            Modifier.align(Alignment.BottomStart).fillMaxWidth()
                .windowInsetsPadding(WindowInsets.safeDrawing).padding(horizontal = 28.dp, vertical = 20.dp),
        ) {
            Text("vineland", style = Type.Wordmark)
            Spacer(Modifier.height(18.dp))
            Text("Send dollars. Choose what the world sees.", style = Type.Title)
            Spacer(Modifier.height(10.dp))
            Text(
                "Fast sends in one transaction. Private hides who paid, with a proof made on this phone.",
                style = Type.Body.copy(color = Noir.Ash),
            )
            Spacer(Modifier.height(36.dp))
            GoldButton(if (connecting) "Waiting for your wallet" else "Connect wallet", onConnect, enabled = !connecting)
            // Connect wallet opens the Seeker's own wallet; this lets Android
            // open another one (Solflare, ...).
            if (!connecting) TextAction("Use another wallet", onConnectOther, Modifier.align(Alignment.CenterHorizontally))
            Spacer(Modifier.height(6.dp))
            Text(
                error ?: "Your wallet signs once, when you shield. Payments never open it.",
                style = Type.Caption.copy(color = if (error != null) Noir.Bone else Noir.Ash),
            )
        }
    }
}
