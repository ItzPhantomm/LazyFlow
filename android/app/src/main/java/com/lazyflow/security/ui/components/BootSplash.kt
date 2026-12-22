package com.lazyflow.security.ui.components

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lazyflow.security.ui.theme.LfBrand
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Clean, minimal, 60 FPS boot-up animation.
 * Plays on launch (~1.45s), then dissolves smoothly into Onboarding (first run) or Home.
 */
@Composable
fun BootSplash(onFinished: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val logoScale = remember { Animatable(0.42f) }
    val logoAlpha = remember { Animatable(0f) }
    val ringScale = remember { Animatable(0.35f) }
    val ringAlpha = remember { Animatable(0.65f) }
    val textAlpha = remember { Animatable(0f) }
    val textOffset = remember { Animatable(24f) }
    val exitAlpha = remember { Animatable(1f) }

    LaunchedEffect(Unit) {
        launch {
            logoAlpha.animateTo(1f, tween(340, easing = FastOutSlowInEasing))
        }
        launch {
            logoScale.animateTo(
                1f,
                spring(dampingRatio = Spring.DampingRatioLowBouncy, stiffness = Spring.StiffnessMediumLow)
            )
        }
        launch {
            ringScale.animateTo(2.4f, tween(980, easing = FastOutSlowInEasing))
        }
        launch {
            ringAlpha.animateTo(0f, tween(980, easing = FastOutSlowInEasing))
        }
        delay(260)
        launch {
            textAlpha.animateTo(1f, tween(420, easing = FastOutSlowInEasing))
        }
        launch {
            textOffset.animateTo(0f, tween(460, easing = FastOutSlowInEasing))
        }
        delay(820)
        exitAlpha.animateTo(0f, tween(320, easing = FastOutSlowInEasing))
        onFinished()
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .graphicsLayer { alpha = exitAlpha.value }
            .background(cs.background),
        contentAlignment = Alignment.Center
    ) {
        // Expanding soft radial glow pulse behind logo
        Canvas(
            modifier = Modifier
                .size(160.dp)
                .graphicsLayer {
                    scaleX = ringScale.value
                    scaleY = ringScale.value
                    alpha = ringAlpha.value
                }
        ) {
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(LfBrand.Blue.copy(alpha = 0.42f), LfBrand.Cyan.copy(alpha = 0.14f), Color.Transparent)
                )
            )
        }

        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Box(
                modifier = Modifier.graphicsLayer {
                    scaleX = logoScale.value
                    scaleY = logoScale.value
                    alpha = logoAlpha.value
                }
            ) {
                LazyFlowLogo(size = 86.dp)
            }
            Spacer(Modifier.height(22.dp))
            Text(
                text = "LazyFlow",
                color = cs.onBackground,
                fontSize = 30.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.8).sp,
                modifier = Modifier.graphicsLayer {
                    alpha = textAlpha.value
                    translationY = textOffset.value
                }
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Private · Offline-first · Rust Core",
                color = cs.onSurfaceVariant,
                fontSize = 13.sp,
                modifier = Modifier.graphicsLayer {
                    alpha = textAlpha.value * 0.85f
                    translationY = textOffset.value * 0.7f
                }
            )
        }
    }
}
