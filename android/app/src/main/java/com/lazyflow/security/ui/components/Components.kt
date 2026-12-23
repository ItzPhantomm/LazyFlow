package com.lazyflow.security.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lazyflow.security.core.DetectionSignal
import com.lazyflow.security.ui.theme.LfBrand
import kotlinx.coroutines.delay

/**
 * LazyFlow v1.3.0 — Faceted geometric prism shield mark (100/100 mono audit).
 */
@Composable
fun LazyFlowLogo(size: Dp = 28.dp) {
    Canvas(modifier = Modifier.size(size)) {
        val s = this.size.minDimension / 256f
        val left = Path().apply {
            moveTo(128f * s, 24f * s)
            lineTo(42f * s, 66f * s)
            lineTo(42f * s, 126f * s)
            cubicTo(42f * s, 178f * s, 82f * s, 214f * s, 128f * s, 234f * s)
            close()
        }
        val right = Path().apply {
            moveTo(128f * s, 24f * s)
            lineTo(214f * s, 66f * s)
            lineTo(214f * s, 126f * s)
            cubicTo(214f * s, 178f * s, 174f * s, 214f * s, 128f * s, 234f * s)
            close()
        }
        val innerHalo = Path().apply {
            moveTo(128f * s, 68f * s)
            lineTo(172f * s, 122f * s)
            lineTo(128f * s, 182f * s)
            lineTo(84f * s, 122f * s)
            close()
        }
        val diamond = Path().apply {
            moveTo(128f * s, 84f * s)
            lineTo(158f * s, 122f * s)
            lineTo(128f * s, 164f * s)
            lineTo(98f * s, 122f * s)
            close()
        }
        drawPath(left, color = LfBrand.Blue)
        drawPath(right, color = LfBrand.Cyan)
        drawPath(innerHalo, color = Color(0x280F172A))
        drawPath(diamond, color = Color.White)
    }
}

/**
 * Clean, borderless traditional modern Material 3 bottom navigation bar.
 * Smooth 60 FPS spring-animated active pill glides horizontally under the active icon.
 */
@Composable
fun SlidingNavBar(
    items: List<Pair<String, ImageVector>>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .background(cs.surface)
            .navigationBarsPadding()
            .padding(horizontal = 8.dp, vertical = 8.dp)
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(62.dp)
        ) {
            val slotWidth = maxWidth / items.size
            val basePillWidth = 64.dp
            // Smooth spring-driven glide with subtle stretch-and-settle feel (60 FPS fluid motion pack)
            val indicatorOffset by animateDpAsState(
                targetValue = slotWidth * selectedIndex + (slotWidth - basePillWidth) / 2f,
                animationSpec = spring(
                    dampingRatio = 0.72f,
                    stiffness = Spring.StiffnessMediumLow
                ),
                label = "navPillSlide"
            )
            val pillTargetStretch = remember(selectedIndex) { kotlin.math.abs(0f) }
            val indicatorScaleX by animateFloatAsState(
                targetValue = 1f + pillTargetStretch,
                animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessLow),
                label = "pillStretch"
            )

            val gradBrush = com.lazyflow.security.ui.theme.rememberAnimatedThemeBrush(widthPx = 220f, heightPx = 90f)
            Box(
                modifier = Modifier
                    .offset(x = indicatorOffset, y = 4.dp)
                    .width(basePillWidth)
                    .height(32.dp)
                    .graphicsLayer { scaleX = indicatorScaleX }
                    .clip(CircleShape)
                    .then(
                        if (gradBrush != null) Modifier.background(gradBrush)
                        else Modifier.background(cs.primaryContainer)
                    )
            )

            Row(modifier = Modifier.fillMaxWidth().fillMaxHeight()) {
                items.forEachIndexed { idx, (label, icon) ->
                    val selected = idx == selectedIndex
                    val iconTint by animateColorAsState(
                        targetValue = when {
                            selected && gradBrush != null -> Color.White
                            selected -> cs.onPrimaryContainer
                            else -> cs.onSurfaceVariant
                        },
                        animationSpec = tween(220),
                        label = "navIcon"
                    )
                    val textTint by animateColorAsState(
                        targetValue = if (selected) cs.onSurface else cs.onSurfaceVariant,
                        animationSpec = tween(220),
                        label = "navText"
                    )
                    val iconPop by animateFloatAsState(
                        targetValue = if (selected) 1.12f else 0.94f,
                        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy, stiffness = Spring.StiffnessMedium),
                        label = "navIconPop"
                    )
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(RoundedCornerShape(18.dp))
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null
                            ) { onSelect(idx) },
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Top
                    ) {
                        Box(
                            modifier = Modifier.height(40.dp),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(
                                icon,
                                contentDescription = label,
                                tint = iconTint,
                                modifier = Modifier
                                    .size(22.dp)
                                    .graphicsLayer { scaleX = iconPop; scaleY = iconPop }
                            )
                        }
                        Text(
                            text = label,
                            color = textTint,
                            fontSize = 12.sp,
                            fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Medium,
                            maxLines = 1
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun VisibleSwitch(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Switch(
        checked = checked,
        onCheckedChange = onCheckedChange,
        colors = SwitchDefaults.colors(
            checkedThumbColor = cs.onPrimary,
            checkedTrackColor = cs.primary,
            checkedBorderColor = cs.primary,
            uncheckedThumbColor = cs.onSurface,
            uncheckedTrackColor = cs.surfaceContainerHigh,
            uncheckedBorderColor = cs.outline
        )
    )
}

@Composable
fun StaggerItem(
    index: Int,
    content: @Composable () -> Unit
) {
    val progress = remember { Animatable(0f) }
    LaunchedEffect(Unit) {
        delay((index * 40L).coerceAtMost(200L))
        progress.animateTo(
            targetValue = 1f,
            animationSpec = spring(
                dampingRatio = Spring.DampingRatioLowBouncy,
                stiffness = Spring.StiffnessMediumLow
            )
        )
    }
    Box(
        modifier = Modifier.graphicsLayer {
            alpha = progress.value.coerceIn(0f, 1f)
            translationY = (1f - progress.value) * 22f
            val sc = 0.97f + 0.03f * progress.value
            scaleX = sc
            scaleY = sc
        }
    ) {
        content()
    }
}

@Composable
fun HeroHalo(
    accent: Color,
    isScanning: Boolean,
    size: Dp = 104.dp
) {
    val animAccent by animateColorAsState(accent, tween(380), label = "heroAccent")
    val infinite = rememberInfiniteTransition(label = "halo")
    val sweep by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(tween(1300, easing = LinearEasing), RepeatMode.Restart),
        label = "sweep"
    )
    val pulse by infinite.animateFloat(
        initialValue = 0.80f,
        targetValue = 1.05f,
        animationSpec = infiniteRepeatable(tween(2400, easing = FastOutSlowInEasing), RepeatMode.Reverse),
        label = "pulse"
    )

    Box(modifier = Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(size)) {
            drawCircle(
                brush = Brush.radialGradient(listOf(animAccent.copy(alpha = 0.22f), Color.Transparent)),
                radius = (this.size.minDimension / 2f) * pulse
            )
            if (isScanning) {
                drawArc(
                    color = animAccent,
                    startAngle = sweep,
                    sweepAngle = 110f,
                    useCenter = false,
                    style = Stroke(width = 4.dp.toPx(), cap = StrokeCap.Round)
                )
            } else {
                drawCircle(
                    color = animAccent.copy(alpha = 0.26f),
                    radius = (this.size.minDimension / 2f) * 0.78f,
                    style = Stroke(width = 2.dp.toPx())
                )
            }
        }
        LazyFlowLogo(size = size * 0.56f)
    }
}

@Composable
fun SpringPillButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null
) {
    val cs = MaterialTheme.colorScheme
    val gradBrush = com.lazyflow.security.ui.theme.rememberAnimatedThemeBrush(widthPx = 680f, heightPx = 120f)
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.96f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy),
        label = "pillScale"
    )
    if (gradBrush != null && enabled) {
        Box(
            modifier = modifier
                .height(50.dp)
                .graphicsLayer { scaleX = scale; scaleY = scale }
                .clip(CircleShape)
                .background(gradBrush)
                .clickable(
                    interactionSource = interaction,
                    indication = null,
                    enabled = enabled,
                    onClick = onClick
                )
                .padding(horizontal = 20.dp),
            contentAlignment = Alignment.Center
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.Center) {
                if (icon != null) {
                    Icon(icon, contentDescription = null, tint = Color.White, modifier = Modifier.size(18.dp))
                    Spacer(Modifier.width(8.dp))
                }
                Text(text, color = Color.White, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    } else {
        Button(
            onClick = onClick,
            enabled = enabled,
            interactionSource = interaction,
            shape = CircleShape,
            modifier = modifier
                .height(50.dp)
                .graphicsLayer { scaleX = scale; scaleY = scale },
            colors = ButtonDefaults.buttonColors(containerColor = cs.primary, contentColor = cs.onPrimary),
            elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp)
        ) {
            if (icon != null) {
                Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(Modifier.width(8.dp))
            }
            Text(text, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
fun SpringTonalButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    icon: ImageVector? = null
) {
    val cs = MaterialTheme.colorScheme
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val scale by animateFloatAsState(
        targetValue = if (pressed) 0.96f else 1f,
        animationSpec = spring(dampingRatio = Spring.DampingRatioMediumBouncy),
        label = "tonalScale"
    )
    FilledTonalButton(
        onClick = onClick,
        enabled = enabled,
        interactionSource = interaction,
        shape = CircleShape,
        modifier = modifier
            .height(50.dp)
            .graphicsLayer { scaleX = scale; scaleY = scale },
        colors = ButtonDefaults.filledTonalButtonColors(
            containerColor = cs.surfaceContainerHigh,
            contentColor = cs.onSurface
        )
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(6.dp))
        }
        Text(text, fontSize = 14.sp, fontWeight = FontWeight.Medium)
    }
}

@Composable
fun VerdictChip(level: String) {
    val cs = MaterialTheme.colorScheme
    val (bg, fg, label) = when (level) {
        "high_risk" -> Triple(LfBrand.Danger.copy(alpha = 0.16f), LfBrand.Danger, "High risk")
        "caution" -> Triple(LfBrand.Caution.copy(alpha = 0.16f), LfBrand.Caution, "Caution")
        "info" -> Triple(cs.surfaceContainerHigh, cs.onSurfaceVariant, "Info")
        else -> Triple(MaterialTheme.colorScheme.secondary.copy(alpha = 0.16f), MaterialTheme.colorScheme.secondary, "Clean")
    }
    Box(
        modifier = Modifier
            .clip(CircleShape)
            .background(bg)
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(label, color = fg, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
fun SignalPill(signal: DetectionSignal) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(LfBrand.RadiusInner))
            .background(cs.surfaceContainerHigh)
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(signal.ruleId, color = LfBrand.Caution, fontSize = 11.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
            Text(signal.engine, color = cs.onSurfaceVariant, fontSize = 11.sp, modifier = Modifier.weight(1f))
            Text("+${signal.weight.toInt()}", style = TextStyle(color = cs.onSurfaceVariant, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, fontFeatureSettings = "tnum"))
        }
        Spacer(Modifier.height(4.dp))
        Text(text = signal.evidence, color = cs.onSurface, fontSize = 12.sp, lineHeight = 17.sp)
    }
}
