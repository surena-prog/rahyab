// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

package app.rahyab.android.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlin.math.cos
import kotlin.math.sin

/** Path of an eight-pointed star (khatam) with outer radius r, inner ratio k. */
fun khatamPath(center: Offset, r: Float, k: Float = 0.76f, rotation: Float = 0f): Path {
    val p = Path()
    for (i in 0 until 16) {
        val rad = if (i % 2 == 0) r else r * k
        val a = Math.toRadians((i * 22.5 - 90 + rotation).toDouble())
        val x = center.x + rad * cos(a).toFloat()
        val y = center.y + rad * sin(a).toFloat()
        if (i == 0) p.moveTo(x, y) else p.lineTo(x, y)
    }
    p.close()
    return p
}

/** The two interlaced squares that draw a traditional khatam outline. */
private fun DrawScope.khatamLines(center: Offset, r: Float, color: Color, width: Float) {
    val h = r / 1.41421356f
    val sq = Path().apply {
        moveTo(center.x - h, center.y - h); lineTo(center.x + h, center.y - h)
        lineTo(center.x + h, center.y + h); lineTo(center.x - h, center.y + h); close()
    }
    val dm = Path().apply {
        moveTo(center.x, center.y - r); lineTo(center.x + r, center.y)
        lineTo(center.x, center.y + r); lineTo(center.x - r, center.y); close()
    }
    val st = Stroke(width, join = StrokeJoin.Round)
    drawPath(sq, color, style = st)
    drawPath(dm, color, style = st)
}

enum class ConnectVisual { OFF, BUSY, ON, ERROR }

/**
 * The connect button: an eight-pointed star that rotates while connecting
 * and glows when connected.
 */
@Composable
fun KhatamConnectButton(
    visual: ConnectVisual,
    onClick: () -> Unit,
    contentDescription: String,
    modifier: Modifier = Modifier,
    size: Dp = 236.dp,
) {
    val cs = MaterialTheme.colorScheme
    val infinite = rememberInfiniteTransition(label = "khatam")
    val spin by infinite.animateFloat(
        0f, 360f, infiniteRepeatable(tween(5200, easing = LinearEasing)), label = "spin",
    )
    val pulse by infinite.animateFloat(
        0f, 1f, infiniteRepeatable(tween(1800, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "pulse",
    )
    val fill by animateColorAsState(
        when (visual) {
            ConnectVisual.ON -> cs.primary
            ConnectVisual.BUSY -> cs.primaryContainer
            ConnectVisual.ERROR -> cs.errorContainer
            ConnectVisual.OFF -> cs.surfaceContainerHighest
        }, tween(500), label = "fill",
    )
    val iconColor by animateColorAsState(
        when (visual) {
            ConnectVisual.ON -> cs.onPrimary
            ConnectVisual.BUSY -> cs.onPrimaryContainer
            ConnectVisual.ERROR -> cs.onErrorContainer
            ConnectVisual.OFF -> cs.primary
        }, tween(500), label = "icon",
    )
    val scale by animateFloatAsState(if (visual == ConnectVisual.ON) 1f else 0.94f, tween(500), label = "scale")
    val lines = cs.primary.copy(alpha = 0.35f)
    val saffron = cs.tertiary

    Box(
        modifier
            .size(size)
            .semantics { this.contentDescription = contentDescription }
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null, role = Role.Button, onClick = onClick,
            ),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(size)) {
            val c = center
            val r = this.size.minDimension / 2f
            // Halo
            if (visual == ConnectVisual.ON) {
                drawCircle(
                    Brush.radialGradient(listOf(fill.copy(alpha = 0.28f + 0.12f * pulse), Color.Transparent), c, r),
                    radius = r, center = c,
                )
            }
            // Outer interlaced outline (rotates while busy)
            val outerR = r * 0.94f
            rotate(if (visual == ConnectVisual.BUSY) spin else 0f, c) {
                khatamLines(c, outerR, lines, 2.dp.toPx())
            }
            // Filled star
            val starR = r * 0.78f * scale
            drawPath(khatamPath(c, starR, rotation = 22.5f), fill)
            // Saffron progress arc while busy
            if (visual == ConnectVisual.BUSY) {
                drawArc(
                    saffron, startAngle = spin * 2f, sweepAngle = 70f, useCenter = false,
                    topLeft = Offset(c.x - r * 0.97f, c.y - r * 0.97f),
                    size = androidx.compose.ui.geometry.Size(r * 1.94f, r * 1.94f),
                    style = Stroke(4.dp.toPx(), cap = StrokeCap.Round),
                )
            }
            // Inner ring
            drawCircle(iconColor.copy(alpha = 0.25f), radius = starR * 0.52f, center = c, style = Stroke(1.5.dp.toPx()))
        }
        Icon(Icons.Rounded.PowerSettingsNew, null, tint = iconColor, modifier = Modifier.size(size * 0.24f))
    }
}

/** Small static logo mark. */
@Composable
fun KhatamMark(modifier: Modifier = Modifier, size: Dp = 32.dp, color: Color = MaterialTheme.colorScheme.primary, dot: Color = MaterialTheme.colorScheme.tertiary) {
    Canvas(modifier.size(size)) {
        val r = this.size.minDimension / 2f
        drawPath(khatamPath(center, r, rotation = 22.5f), color)
        drawCircle(dot, radius = r * 0.22f, center = center)
    }
}
