package com.lazyflow.security.ui.theme

import android.os.Build
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

object LfBrand {
    val Blue = Color(0xFF2563EB)
    val Cyan = Color(0xFF06B6D4)
    val Safe = Color(0xFF10B981)
    val Caution = Color(0xFFF59E0B)
    val Danger = Color(0xFFEF4444)

    val RadiusHero = 28.dp
    val RadiusCard = 22.dp
    val RadiusInner = 14.dp
    val ScreenPad = 16.dp
}

data class ThemeGradientConfig(
    val enabled: Boolean = false,
    val stops: List<Color> = listOf(Color(0xFF2563EB), Color(0xFF06B6D4)),
    val angleDegrees: Float = 135f
) {
    fun toBrush(widthPx: Float = 900f, heightPx: Float = 360f, shiftPhase: Float = 0f): Brush {
        val safeStops = if (stops.size >= 2) stops else listOf(Color(0xFF2563EB), Color(0xFF06B6D4))
        val rad = (angleDegrees + shiftPhase * 28f) * (PI / 180.0)
        val dx = cos(rad).toFloat()
        val dy = sin(rad).toFloat()
        val cx = widthPx / 2f + (shiftPhase - 0.5f) * widthPx * 0.28f
        val cy = heightPx / 2f
        val half = kotlin.math.max(widthPx, heightPx) / 2f
        return Brush.linearGradient(
            colors = safeStops,
            start = Offset(cx - dx * half, cy - dy * half),
            end = Offset(cx + dx * half, cy + dy * half)
        )
    }
}

val LocalThemeGradient = staticCompositionLocalOf { ThemeGradientConfig() }

/**
 * Returns a slow, subtle, flawlessly animated gradient Brush when custom gradient is enabled,
 * or null when disabled (so components fall back cleanly to solid primary / secondary colors).
 */
@Composable
fun rememberAnimatedThemeBrush(widthPx: Float = 900f, heightPx: Float = 260f): Brush? {
    val cfg = LocalThemeGradient.current
    if (!cfg.enabled) return null
    val inf = rememberInfiniteTransition(label = "themeGradShift")
    val phase by inf.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 5600, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "themeGradPhase"
    )
    return cfg.toBrush(widthPx = widthPx, heightPx = heightPx, shiftPhase = phase)
}

/**
 * Status/accent text color helper: uses animated gradient Brush when enabled,
 * otherwise uses the theme's secondary color (replacing hardcoded green text).
 */
@Composable
fun themedStatusTextStyle(
    fontSize: androidx.compose.ui.unit.TextUnit,
    fontWeight: FontWeight = FontWeight.Medium
): TextStyle {
    val brush = rememberAnimatedThemeBrush(widthPx = 520f, heightPx = 80f)
    return if (brush != null) {
        TextStyle(brush = brush, fontSize = fontSize, fontWeight = fontWeight)
    } else {
        TextStyle(color = MaterialTheme.colorScheme.secondary, fontSize = fontSize, fontWeight = fontWeight)
    }
}

private val LazyFlowDarkScheme = darkColorScheme(
    primary = Color(0xFF8AB4F8),
    onPrimary = Color(0xFF062E6F),
    primaryContainer = Color(0xFF163769),
    onPrimaryContainer = Color(0xFFD3E3FD),
    secondary = Color(0xFF6DD5FA),
    onSecondary = Color(0xFF003546),
    secondaryContainer = Color(0xFF0F3D4E),
    onSecondaryContainer = Color(0xFFB8ECFF),
    tertiary = Color(0xFFA78BFA),
    onTertiary = Color(0xFF1E0B4B),
    tertiaryContainer = Color(0xFF2D1F5A),
    onTertiaryContainer = Color(0xFFE9D5FF),
    background = Color(0xFF0F131A),
    onBackground = Color(0xFFE8EEF7),
    surface = Color(0xFF171D26),
    onSurface = Color(0xFFE8EEF7),
    surfaceContainer = Color(0xFF1C232E),
    surfaceContainerHigh = Color(0xFF242D3B),
    surfaceVariant = Color(0xFF252E3D),
    onSurfaceVariant = Color(0xFFA6B3C7),
    outline = Color(0xFF55657E),
    outlineVariant = Color(0xFF283244),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A)
)

private val LazyFlowGreenScheme = darkColorScheme(
    primary = Color(0xFF34D399),
    onPrimary = Color(0xFF04251E),
    primaryContainer = Color(0xFF123A2E),
    onPrimaryContainer = Color(0xFFA7F3D0),
    secondary = Color(0xFF5EEAD4),
    onSecondary = Color(0xFF003731),
    secondaryContainer = Color(0xFF0D3D38),
    onSecondaryContainer = Color(0xFFCCFBF1),
    tertiary = Color(0xFF86EFAC),
    onTertiary = Color(0xFF052E16),
    tertiaryContainer = Color(0xFF14532D),
    onTertiaryContainer = Color(0xFFDCFCE7),
    background = Color(0xFF0D1311),
    onBackground = Color(0xFFE9F4EE),
    surface = Color(0xFF141D1A),
    onSurface = Color(0xFFE9F4EE),
    surfaceContainer = Color(0xFF192420),
    surfaceContainerHigh = Color(0xFF202E29),
    surfaceVariant = Color(0xFF22312B),
    onSurfaceVariant = Color(0xFF9EB5AB),
    outline = Color(0xFF4F6B60),
    outlineVariant = Color(0xFF24352E),
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A)
)

private val LazyFlowLightScheme = lightColorScheme(
    primary = Color(0xFF2563EB),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFDCE7FE),
    onPrimaryContainer = Color(0xFF0A2E75),
    secondary = Color(0xFF0891B2),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFCFFAFE),
    onSecondaryContainer = Color(0xFF083344),
    tertiary = Color(0xFF7C3AED),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFEDE9FE),
    onTertiaryContainer = Color(0xFF3B0764),
    background = Color(0xFFF4F7FC),
    onBackground = Color(0xFF141B26),
    surface = Color.White,
    onSurface = Color(0xFF141B26),
    surfaceContainer = Color(0xFFEDF1F8),
    surfaceContainerHigh = Color(0xFFE2E8F2),
    surfaceVariant = Color(0xFFE5EAF3),
    onSurfaceVariant = Color(0xFF4B5669),
    outline = Color(0xFF8391A6),
    outlineVariant = Color(0xFFD4DCE9),
    error = Color(0xFFDC2626),
    onError = Color.White
)

private fun customDarkScheme(primary: Color, secondary: Color, accent: Color) = darkColorScheme(
    primary = primary,
    onPrimary = if (primary.luminance() > 0.48f) Color(0xFF0B1018) else Color.White,
    primaryContainer = lerp(Color(0xFF121722), primary, 0.28f),
    onPrimaryContainer = lerp(primary, Color.White, 0.72f),
    secondary = secondary,
    onSecondary = if (secondary.luminance() > 0.48f) Color(0xFF06161B) else Color.White,
    secondaryContainer = lerp(Color(0xFF121722), secondary, 0.26f),
    onSecondaryContainer = lerp(secondary, Color.White, 0.72f),
    tertiary = accent,
    onTertiary = if (accent.luminance() > 0.48f) Color(0xFF150A22) else Color.White,
    tertiaryContainer = lerp(Color(0xFF121722), accent, 0.28f),
    onTertiaryContainer = lerp(accent, Color.White, 0.74f),
    background = lerp(Color(0xFF0B0E14), primary, 0.04f),
    onBackground = Color(0xFFE8EEF7),
    surface = lerp(Color(0xFF131822), primary, 0.06f),
    onSurface = Color(0xFFE8EEF7),
    surfaceContainer = lerp(Color(0xFF181E2A), secondary, 0.07f),
    surfaceContainerHigh = lerp(Color(0xFF202837), accent, 0.08f),
    surfaceVariant = lerp(Color(0xFF222B3B), secondary, 0.09f),
    onSurfaceVariant = Color(0xFFA8B5CA),
    outline = lerp(Color(0xFF4B5A73), secondary, 0.30f),
    outlineVariant = lerp(Color(0xFF263042), primary, 0.20f),
    surfaceTint = primary,
    error = Color(0xFFF87171),
    onError = Color(0xFF450A0A)
)

private val LazyFlowTypography = Typography(
    headlineLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 27.sp,
        lineHeight = 33.sp,
        letterSpacing = (-0.5).sp
    ),
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 26.sp,
        letterSpacing = (-0.3).sp
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.sp,
        lineHeight = 17.sp
    )
)

@Composable
fun LazyFlowTheme(
    themeMode: String = "dynamic",
    customPrimary: Color = Color(0xFF7C9CFF),
    customSecondary: Color = Color(0xFF5EEAD4),
    customAccent: Color = Color(0xFFC084FC),
    gradientEnabled: Boolean = false,
    gradientStops: List<Color> = listOf(customPrimary, customSecondary, customAccent),
    gradientAngle: Float = 135f,
    content: @Composable () -> Unit
) {
    val context = LocalContext.current
    val systemDark = isSystemInDarkTheme()
    val useDark = when (themeMode) {
        "dark", "green", "custom" -> true
        "light" -> false
        else -> systemDark
    }

    val colorScheme = when {
        themeMode == "custom" -> customDarkScheme(customPrimary, customSecondary, customAccent)
        themeMode == "green" -> LazyFlowGreenScheme
        themeMode == "dynamic" && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
            if (useDark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
        }
        useDark -> LazyFlowDarkScheme
        else -> LazyFlowLightScheme
    }

    val resolvedGradient = if (themeMode == "custom" && gradientEnabled) {
        ThemeGradientConfig(
            enabled = true,
            stops = if (gradientStops.size >= 2) gradientStops else listOf(customPrimary, customSecondary, customAccent),
            angleDegrees = gradientAngle
        )
    } else {
        ThemeGradientConfig(
            enabled = false,
            stops = listOf(colorScheme.primary, colorScheme.secondary, colorScheme.tertiary),
            angleDegrees = gradientAngle
        )
    }

    CompositionLocalProvider(LocalThemeGradient provides resolvedGradient) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = LazyFlowTypography,
            content = content
        )
    }
}
