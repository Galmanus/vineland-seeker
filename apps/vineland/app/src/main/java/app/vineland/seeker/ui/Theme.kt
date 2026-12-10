package app.vineland.seeker.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp
import app.vineland.seeker.R

/** Vineland noir. Gold is for actions only; lapis (the allegory's cloak)
 *  marks the Private route and nothing else. */
object Noir {
    val Night = Color(0xFF050505)
    val Bone = Color(0xFFEFE8DD)
    val Ash = Color(0xFF8C8478)
    val Seam = Color(0xFF1F1C18)
    val Gold = Color(0xFFB08636)
    val Lapis = Color(0xFF22356E)
    /** The sphere's light, sampled from the painting. */
    val Glow = Color(0xFFF3E3B8)
}

val OpenSans = FontFamily(
    Font(R.font.open_sans_light, FontWeight.Light),
    Font(R.font.open_sans_regular, FontWeight.Normal),
    Font(R.font.open_sans_semibold, FontWeight.SemiBold),
)

/** The surface every grouped block sits on (Home, Pay, Shield, Charge). */
val CardShape = androidx.compose.foundation.shape.RoundedCornerShape(22.dp)

/** A filled card: the one container style of the app. */
fun Modifier.card(): Modifier =
    this.fillMaxWidth().clip(CardShape).background(Noir.Seam).padding(horizontal = 18.dp, vertical = 12.dp)

object Type {
    val Display = TextStyle(
        fontFamily = OpenSans, fontWeight = FontWeight.Light, fontSize = 54.sp, lineHeight = 62.sp,
        letterSpacing = (-1.4).sp, fontFeatureSettings = "tnum", color = Noir.Bone,
    )
    val Wordmark = TextStyle(fontFamily = OpenSans, fontWeight = FontWeight.Light, fontSize = 32.sp, letterSpacing = (-0.6).sp, color = Noir.Bone)
    val Title = TextStyle(fontFamily = OpenSans, fontWeight = FontWeight.Normal, fontSize = 24.sp, lineHeight = 31.sp, letterSpacing = (-0.3).sp, color = Noir.Bone)
    val Body = TextStyle(fontFamily = OpenSans, fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp, color = Noir.Bone)
    val Caption = TextStyle(fontFamily = OpenSans, fontWeight = FontWeight.Normal, fontSize = 13.sp, lineHeight = 19.sp, color = Noir.Ash)
    val Figure = Body.copy(fontFeatureSettings = "tnum")
    val Button = TextStyle(fontFamily = OpenSans, fontWeight = FontWeight.SemiBold, fontSize = 16.sp, letterSpacing = 0.1.sp)
}
