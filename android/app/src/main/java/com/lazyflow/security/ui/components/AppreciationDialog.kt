package com.lazyflow.security.ui.components

import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay

/**
 * Animated, minimal Material 3 Expressive appreciation popup shown after startup.
 * Features a subtle side-grow spring entrance on the "Star repo" button with zero layout shift.
 */
@Composable
fun AppreciationDialog(
    onStarRepo: () -> Unit,
    onShare: () -> Unit,
    onDismiss: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    var shown by remember { mutableStateOf(false) }
    var starShown by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        shown = true
        delay(140L)
        starShown = true
    }

    val scale by animateFloatAsState(
        targetValue = if (shown) 1f else 0.88f,
        animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMediumLow),
        label = "apprecScale"
    )
    val alpha by animateFloatAsState(
        targetValue = if (shown) 1f else 0f,
        animationSpec = tween(220),
        label = "apprecAlpha"
    )

    // Subtle side-grow entrance for "Star repo" (anchors left edge, zero layout shift)
    val starScaleX by animateFloatAsState(
        targetValue = if (starShown) 1f else 0.25f,
        animationSpec = spring(dampingRatio = 0.72f, stiffness = Spring.StiffnessMediumLow),
        label = "starScaleX"
    )
    val starScaleY by animateFloatAsState(
        targetValue = if (starShown) 1f else 0.90f,
        animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMediumLow),
        label = "starScaleY"
    )
    val starAlpha by animateFloatAsState(
        targetValue = if (starShown) 1f else 0f,
        animationSpec = tween(240),
        label = "starAlpha"
    )

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color(0x88000000))
            .alpha(alpha)
            .clickable(onClick = onDismiss),
        contentAlignment = Alignment.Center
    ) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp)
                .scale(scale)
                .clickable(enabled = false) {},
            shape = RoundedCornerShape(30.dp),
            color = cs.surface,
            tonalElevation = 8.dp,
            shadowElevation = 12.dp
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 24.dp, vertical = 26.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(62.dp)
                        .clip(RoundedCornerShape(20.dp))
                        .background(cs.primaryContainer.copy(alpha = 0.7f))
                        .border(1.dp, cs.primary.copy(alpha = 0.25f), RoundedCornerShape(20.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    LazyFlowLogo(size = 38.dp)
                }

                Text(
                    "Thanks for downloading LazyFlow",
                    color = cs.onSurface,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.4).sp,
                    textAlign = TextAlign.Center
                )

                Text(
                    "Built free and open source for everyone. If LazyFlow helps keep you safe, starring the repo or sharing it with friends means a lot.",
                    color = cs.onSurfaceVariant,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    textAlign = TextAlign.Center
                )

                Spacer(Modifier.height(4.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Box(
                        modifier = Modifier
                            .weight(1f)
                            .graphicsLayer {
                                transformOrigin = TransformOrigin(0f, 0.5f)
                                scaleX = starScaleX
                                scaleY = starScaleY
                                this.alpha = starAlpha
                            }
                    ) {
                        SpringPillButton(
                            text = "Star repo",
                            icon = Icons.Rounded.Star,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = onStarRepo
                        )
                    }
                    SpringTonalButton(
                        text = "Share",
                        icon = Icons.Rounded.Share,
                        onClick = onShare
                    )
                }

                TextButton(onClick = onDismiss) {
                    Text(
                        "Dismiss",
                        color = cs.onSurfaceVariant,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium
                    )
                }
            }
        }
    }
}
