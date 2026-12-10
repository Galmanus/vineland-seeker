package app.vineland.seeker.ui

import androidx.compose.foundation.Image
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import app.vineland.seeker.R

/**
 * The Vineland mark: the "V." of the dApp Store icon (mark_v.xml, a vector,
 * sharp at any size). The sphere is kept for transactions in flight.
 */
@Composable
fun Mark(modifier: Modifier = Modifier) {
    Image(painterResource(R.drawable.mark_v), contentDescription = null, modifier = modifier)
}
