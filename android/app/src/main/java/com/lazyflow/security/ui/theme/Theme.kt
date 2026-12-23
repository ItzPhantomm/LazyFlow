package com.lazyflow.security.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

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

private val LazyFlowDarkScheme = darkColorScheme(
    primary = Color(0xFF8AB4F8),
    onPrimary = Color(0xFF062E6F),
    primaryContainer = Color(0xFF163769),
    onPrimaryContainer = Color(0xFFD3E3FD),
    secondary = Color(0xFF6DD5FA),
    onSecondary = Color(0xFF003546),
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
    onPrimary = if (primary.luminance() > 0.45f) Color(0xFF0B1018) else Color.White,
    primaryContainer = primary.copy(alpha = 0.22f),
    onPrimaryContainer = Color(0xFFEAF0FA),
    secondary = secondary,
    onSecondary = if (secondary.luminance() > 0.45f) Color(0xFF06161B) else Color.White,
    secondaryContainer = secondary.copy(alpha = 0.20f),
    onSecondaryContainer = Color(0xFFE4F6F8),
    tertiary = accent,
    onTertiary = if (accent.luminance() > 0.45f) Color(0xFF150A22) else Color.White,
    tertiaryContainer = accent.copy(alpha = 0.22f),
    onTertiaryContainer = Color(0xFFF3E8FF),
    background = Color(0xFF0F1218),
    onBackground = Color(0xFFE8EEF7),
    surface = Color(0xFF161B24),
    onSurface = Color(0xFFE8EEF7),
    surfaceContainer = Color(0xFF1B212C),
    surfaceContainerHigh = Color(0xFF232B39),
    surfaceVariant = Color(0xFF242C3A),
    onSurfaceVariant = Color(0xFFA6B3C7),
    outline = Color(0xFF55657E),
    outlineVariant = Color(0xFF2A3446),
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

    MaterialTheme(
        colorScheme = colorScheme,
        typography = LazyFlowTypography,
        content = content
    )
}
