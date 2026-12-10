package app.vineland.seeker.ui

import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp
import androidx.compose.ui.util.lerp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt

private const val TAU = (2 * PI).toFloat()

/** The warm white at the heart of the painting's sphere. */
private val Ember = Color(0xFFFFF4D6)

/**
 * The sphere of light from the allegory: a constellation inside a glass ball,
 * turning slowly. [progress] 0..1 is real progress:
 *
 * - the stars light up one by one, from one seed star outward;
 * - chords grow between them in the same order;
 * - in the last stretch spokes close on a bright core.
 *
 * [core] (0..1) lights the core outright: the moment a proof verifies or a
 * payment lands. Stars only twinkle in place; nothing travels across the
 * sphere. With animations off in Android settings, time stands still and
 * only progress moves.
 */
@Composable
fun Sphere(progress: Float, modifier: Modifier = Modifier, spin: Boolean = true, core: Float = 0f) {
    val model = remember { SphereModel(42) }
    val motion = rememberMotionEnabled()
    val time by produceState(0f, motion) {
        if (!motion) return@produceState
        val start = withFrameNanos { it }
        while (true) withFrameNanos { value = (it - start) / 1e9f }
    }
    val p = progress.coerceIn(0f, 1f)

    Canvas(modifier) {
        val r = size.minDimension / 2f * 0.74f
        val c = center
        val px = 1.dp.toPx()
        val angle = if (spin) 0.7f + time * TAU / 32f else 0.7f
        val spoke = ((p - 0.86f) / 0.14f).coerceIn(0f, 1f)
        val lit = maxOf(spoke, core.coerceIn(0f, 1f))
        val breath = 0.5f + 0.5f * sin(time * 1.4f)

        // Halo of warm light around the glass; it grows with the proof.
        val halo = 0.10f + 0.16f * p + 0.22f * lit
        drawCircle(
            Brush.radialGradient(listOf(Noir.Glow.copy(alpha = halo), Noir.Gold.copy(alpha = halo * 0.35f), Color.Transparent), c, r * 1.8f),
            r * 1.8f, c,
        )

        // Glass body: clear at the centre, denser toward the edge.
        drawCircle(
            Brush.radialGradient(listOf(Noir.Glow.copy(alpha = 0.03f), Noir.Glow.copy(alpha = 0.06f), Noir.Glow.copy(alpha = 0.13f)), c, r),
            r, c,
        )

        val (sx, sy, depth) = model.project(angle, 0.42f, c, r)
        val starsShown = (p / 0.30f).coerceIn(0f, 1f) * model.n
        val edgesShown = ((p - 0.12f) / 0.74f).coerceIn(0f, 1f) * model.edgeCount

        // Chords, the back ones dim as if seen through the glass.
        for (k in 0 until model.edgeCount) {
            val f = (edgesShown - k).coerceIn(0f, 1f)
            if (f <= 0f) break
            val a = model.edges[2 * k]; val b = model.edges[2 * k + 1]
            val d = (depth[a] + depth[b]) / 2f
            drawLine(
                Noir.Glow.copy(alpha = 0.07f + 0.55f * d * d),
                Offset(sx[a], sy[a]), Offset(lerp(sx[a], sx[b], f), lerp(sy[a], sy[b], f)),
                strokeWidth = (0.5f + 0.8f * d) * px, cap = StrokeCap.Round,
            )
        }

        // Spokes close on the core.
        if (spoke > 0f) for (i in model.spokes) {
            drawLine(
                Brush.linearGradient(listOf(Noir.Glow.copy(alpha = 0.10f + 0.40f * depth[i]), Ember.copy(alpha = 0.75f)), Offset(sx[i], sy[i]), c),
                Offset(sx[i], sy[i]), Offset(lerp(sx[i], c.x, spoke), lerp(sy[i], c.y, spoke)),
                strokeWidth = 0.7f * px, cap = StrokeCap.Round,
            )
        }

        // Stars: a soft glow and a bright point, twinkling in place.
        for (rank in 0 until model.n) {
            val on = (starsShown - rank).coerceIn(0f, 1f)
            if (on <= 0f) break
            val i = model.order[rank]
            val d = depth[i]
            val tw = 0.75f + 0.25f * sin(time * (1.1f + model.phase[i]) + model.phase[i] * 9f)
            val a = on * (0.20f + 0.80f * d * d) * tw
            val at = Offset(sx[i], sy[i])
            val g = (2.6f + 4.2f * d) * px
            drawCircle(Brush.radialGradient(listOf(Noir.Glow.copy(alpha = 0.55f * a), Color.Transparent), at, g), g, at, blendMode = BlendMode.Plus)
            drawCircle(Ember.copy(alpha = a), (0.6f + 1.1f * d) * px, at)
        }

        // Core: the bright star at the heart, with a thin cross glint.
        if (lit > 0f) {
            val cr = r * (0.30f + 0.04f * breath)
            drawCircle(
                Brush.radialGradient(listOf(Color.White.copy(alpha = lit), Ember.copy(alpha = 0.75f * lit), Noir.Gold.copy(alpha = 0.20f * lit), Color.Transparent), c, cr),
                cr, c, blendMode = BlendMode.Plus,
            )
            val glint = r * 0.42f * lit
            for ((dx, dy) in listOf(1f to 0f, 0f to 1f)) {
                val from = Offset(c.x - dx * glint, c.y - dy * glint)
                val to = Offset(c.x + dx * glint, c.y + dy * glint)
                drawLine(
                    Brush.linearGradient(listOf(Color.Transparent, Ember.copy(alpha = 0.7f * lit), Color.Transparent), from, to),
                    from, to, strokeWidth = 1.1f * px, cap = StrokeCap.Round, blendMode = BlendMode.Plus,
                )
            }
        }

        // Rim, brighter where the light hits (upper left), and a reflection.
        drawCircle(
            Brush.linearGradient(listOf(Noir.Glow.copy(alpha = 0.55f), Noir.Glow.copy(alpha = 0.12f), Noir.Gold.copy(alpha = 0.30f)), Offset(c.x - r, c.y - r), Offset(c.x + r, c.y + r)),
            r, c, style = Stroke(1.1f * px),
        )
        drawArc(
            Brush.linearGradient(listOf(Color.Transparent, Color.White.copy(alpha = 0.28f), Color.Transparent), Offset(c.x - r, c.y), Offset(c.x, c.y - r)),
            startAngle = 195f, sweepAngle = 60f, useCenter = false,
            topLeft = Offset(c.x - r * 0.86f, c.y - r * 0.86f), size = Size(r * 1.72f, r * 1.72f),
            style = Stroke(2.2f * px, cap = StrokeCap.Round),
        )
    }
}

/** Points on a Fibonacci sphere, each joined to its 3 nearest neighbours.
 *  Stars and chords are ordered by closeness to one seed star, so the
 *  constellation grows outward from it. */
private class SphereModel(val n: Int) {
    private val pts = Array(n) { i ->
        val y = 1f - 2f * (i + 0.5f) / n
        val rr = sqrt(1f - y * y)
        val t = (PI * (3.0 - sqrt(5.0))).toFloat() * i
        floatArrayOf(cos(t) * rr, y, sin(t) * rr)
    }
    private val seed = pts[n / 3]
    private fun toward(i: Int) = (0..2).sumOf { (pts[i][it] * seed[it]).toDouble() }
    val order: IntArray = (0 until n).sortedByDescending { toward(it) }.toIntArray()
    val phase = FloatArray(n) { i -> (i * 0.618034f) % 1f }
    val edges: IntArray
    val edgeCount: Int
    val spokes = IntArray((n + 2) / 3) { it * 3 }

    init {
        fun d2(a: Int, b: Int) = (0..2).sumOf { ((pts[a][it] - pts[b][it]) * (pts[a][it] - pts[b][it])).toDouble() }
        val pairs = LinkedHashSet<Pair<Int, Int>>()
        for (i in 0 until n) for (j in (0 until n).filter { it != i }.sortedBy { d2(i, it) }.take(3)) {
            pairs.add(minOf(i, j) to maxOf(i, j))
        }
        val ordered = pairs.sortedByDescending { (a, b) -> toward(a) + toward(b) }
        edges = ordered.flatMap { listOf(it.first, it.second) }.toIntArray()
        edgeCount = ordered.size
    }

    /** Screen x, screen y and depth (0 back, 1 front) for every point. */
    fun project(angle: Float, tilt: Float, c: Offset, r: Float): Triple<FloatArray, FloatArray, FloatArray> {
        val ca = cos(angle); val sa = sin(angle); val ct = cos(tilt); val st = sin(tilt)
        val xs = FloatArray(n); val ys = FloatArray(n); val ds = FloatArray(n)
        for (i in 0 until n) {
            val x = pts[i][0]; val y = pts[i][1]; val z = pts[i][2]
            val x1 = x * ca + z * sa
            val z1 = -x * sa + z * ca
            val y2 = y * ct - z1 * st
            val z2 = y * st + z1 * ct
            xs[i] = c.x + x1 * r; ys[i] = c.y - y2 * r; ds[i] = (z2 + 1f) / 2f
        }
        return Triple(xs, ys, ds)
    }
}
