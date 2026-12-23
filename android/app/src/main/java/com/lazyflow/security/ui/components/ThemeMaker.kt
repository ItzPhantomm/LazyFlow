package com.lazyflow.security.ui.components

import android.graphics.Color as AndroidColor
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lazyflow.security.ui.theme.ThemeGradientConfig

private data class ThemePreset(
    val name: String,
    val primary: Long,
    val secondary: Long,
    val accent: Long
)

private val PRESETS = listOf(
    ThemePreset("Cobalt", 0xFF7C9CFFL, 0xFF5EEAD4L, 0xFFC084FCL),
    ThemePreset("Aurora", 0xFF34D399L, 0xFF38BDF8L, 0xFFA78BFAL),
    ThemePreset("Sunset", 0xFFFB923CL, 0xFFF472B6L, 0xFFFACC15L),
    ThemePreset("Crimson", 0xFFF87171L, 0xFFFBBF24L, 0xFFE879F9L),
    ThemePreset("Ocean", 0xFF38BDF8L, 0xFF2DD4BFL, 0xFF818CF8L)
)

/**
 * Full-featured Material 3 Expressive Theme Maker:
 * - Curated palette presets
 * - Live preview card (Primary, Secondary, Accent, Gradient)
 * - Draggable HSV crosshair color picker with HEX/RGB inputs
 * - Multi-stop gradient builder (2–5 stops + angle slider)
 */
@Composable
fun ThemeMakerPanel(
    primaryArgb: Long,
    secondaryArgb: Long,
    accentArgb: Long,
    gradientEnabled: Boolean,
    onGradientEnabledChange: (Boolean) -> Unit,
    gradientStops: List<Long>,
    gradientAngle: Float,
    onPrimaryChange: (Long) -> Unit,
    onSecondaryChange: (Long) -> Unit,
    onAccentChange: (Long) -> Unit,
    onGradientStopsChange: (List<Long>) -> Unit,
    onGradientAngleChange: (Float) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    var pickerTarget by remember { mutableStateOf<String?>(null) } // "primary" | "secondary" | "accent" | "stop:idx"
    var pickerInitial by remember { mutableStateOf(primaryArgb) }

    val previewBrush = remember(gradientEnabled, gradientStops, gradientAngle, primaryArgb) {
        if (gradientEnabled) {
            ThemeGradientConfig(
                enabled = true,
                stops = gradientStops.map { Color(it) },
                angleDegrees = gradientAngle
            ).toBrush(widthPx = 900f, heightPx = 220f)
        } else {
            Brush.linearGradient(listOf(Color(primaryArgb), Color(primaryArgb)))
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        // Live Gradient & Role Preview Card
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .background(previewBrush)
                .padding(horizontal = 16.dp, vertical = 14.dp)
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    if (gradientEnabled) "Live animated gradient preview" else "Live solid theme preview",
                    color = if (Color(if (gradientEnabled) gradientStops.firstOrNull() ?: primaryArgb else primaryArgb).luminance() > 0.55f) Color(0xFF0F131A) else Color.White,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    PreviewBadge("Primary", Color(primaryArgb))
                    PreviewBadge("Secondary", Color(secondaryArgb))
                    PreviewBadge("Accent", Color(accentArgb))
                }
            }
        }

        // Quick Presets
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            PRESETS.forEach { p ->
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(12.dp))
                        .background(cs.surfaceContainerHigh)
                        .clickable {
                            onPrimaryChange(p.primary)
                            onSecondaryChange(p.secondary)
                            onAccentChange(p.accent)
                            onGradientStopsChange(listOf(p.primary, p.secondary, p.accent))
                        }
                        .padding(vertical = 8.dp, horizontal = 4.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(horizontalArrangement = Arrangement.spacedBy(3.dp)) {
                            Box(Modifier.size(8.dp).clip(CircleShape).background(Color(p.primary)))
                            Box(Modifier.size(8.dp).clip(CircleShape).background(Color(p.secondary)))
                            Box(Modifier.size(8.dp).clip(CircleShape).background(Color(p.accent)))
                        }
                        Text(p.name, fontSize = 10.sp, color = cs.onSurface, fontWeight = FontWeight.Medium, maxLines = 1)
                    }
                }
            }
        }

        // Role Color Pickers (tap to open full HEX/RGB + crosshair picker)
        ColorRoleRow("Primary", primaryArgb) {
            pickerInitial = primaryArgb
            pickerTarget = "primary"
        }
        ColorRoleRow("Secondary", secondaryArgb) {
            pickerInitial = secondaryArgb
            pickerTarget = "secondary"
        }
        ColorRoleRow("Accent", accentArgb) {
            pickerInitial = accentArgb
            pickerTarget = "accent"
        }

        // Explicit Enable Gradient Toggle (separates flat Custom theme from animated Gradient mode)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(cs.surfaceContainer)
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Enable animated gradient", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                Text(
                    if (gradientEnabled) "Active on buttons, nav pill & status accents" else "Off · using flat solid primary/secondary/accent",
                    color = cs.onSurfaceVariant,
                    fontSize = 11.sp
                )
            }
            VisibleSwitch(checked = gradientEnabled, onCheckedChange = onGradientEnabledChange)
        }

        // Multi-stop Gradient Builder (shown when gradient is enabled)
        if (gradientEnabled) Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(cs.surfaceContainer)
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(
                    "Gradient stops (${gradientStops.size}/5)",
                    color = cs.onSurface,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f)
                )
                if (gradientStops.size < 5) {
                    TextButton(onClick = {
                        val next = gradientStops + accentArgb
                        onGradientStopsChange(next)
                    }) {
                        Icon(Icons.Rounded.Add, null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text("Add stop", fontSize = 11.sp)
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                gradientStops.forEachIndexed { idx, argb ->
                    Box(contentAlignment = Alignment.TopEnd) {
                        Box(
                            modifier = Modifier
                                .size(38.dp)
                                .clip(RoundedCornerShape(12.dp))
                                .background(Color(argb))
                                .border(1.dp, cs.outlineVariant, RoundedCornerShape(12.dp))
                                .clickable {
                                    pickerInitial = argb
                                    pickerTarget = "stop:$idx"
                                }
                        )
                        if (gradientStops.size > 2) {
                            Box(
                                modifier = Modifier
                                    .size(16.dp)
                                    .clip(CircleShape)
                                    .background(cs.surface)
                                    .clickable {
                                        val next = gradientStops.filterIndexed { i, _ -> i != idx }
                                        onGradientStopsChange(next)
                                    },
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(Icons.Rounded.DeleteOutline, contentDescription = "Remove stop", tint = cs.error, modifier = Modifier.size(11.dp))
                            }
                        }
                    }
                }
            }

            Text("Angle: ${gradientAngle.toInt()}°", color = cs.onSurfaceVariant, fontSize = 11.sp)
            Slider(
                value = gradientAngle,
                onValueChange = onGradientAngleChange,
                valueRange = 0f..360f,
                colors = SliderDefaults.colors(
                    thumbColor = cs.secondary,
                    activeTrackColor = cs.secondary
                )
            )
        }
    }

    pickerTarget?.let { target ->
        CustomColorPickerDialog(
            title = when {
                target == "primary" -> "Pick Primary Color"
                target == "secondary" -> "Pick Secondary Color"
                target == "accent" -> "Pick Accent Color"
                else -> "Pick Gradient Stop"
            },
            initialArgb = pickerInitial,
            onDismiss = { pickerTarget = null },
            onConfirm = { chosen ->
                when {
                    target == "primary" -> onPrimaryChange(chosen)
                    target == "secondary" -> onSecondaryChange(chosen)
                    target == "accent" -> onAccentChange(chosen)
                    target.startsWith("stop:") -> {
                        val idx = target.removePrefix("stop:").toIntOrNull()
                        if (idx != null && idx in gradientStops.indices) {
                            val next = gradientStops.toMutableList().apply { this[idx] = chosen }
                            onGradientStopsChange(next)
                        }
                    }
                }
                pickerTarget = null
            }
        )
    }
}

@Composable
private fun PreviewBadge(label: String, color: Color) {
    val onColor = if (color.luminance() > 0.48f) Color(0xFF0B1018) else Color.White
    Box(
        modifier = Modifier
            .clip(CircleShape)
            .background(color)
            .padding(horizontal = 10.dp, vertical = 4.dp)
    ) {
        Text(label, color = onColor, fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun ColorRoleRow(label: String, argb: Long, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    val hex = "#%06X".format(argb and 0xFFFFFFL)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(cs.surfaceContainer)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(28.dp)
                .clip(CircleShape)
                .background(Color(argb))
                .border(1.5.dp, Color.White.copy(alpha = 0.25f), CircleShape)
        )
        Spacer(Modifier.width(12.dp))
        Text(label, color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f))
        Text(hex, color = cs.onSurfaceVariant, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
    }
}

/**
 * Interactive HSV Color Picker dialog with:
 * - Draggable 2D Saturation/Value crosshair canvas
 * - Hue slider (0..360)
 * - Live HEX input + RGB inputs
 */
@Composable
fun CustomColorPickerDialog(
    title: String,
    initialArgb: Long,
    onDismiss: () -> Unit,
    onConfirm: (Long) -> Unit
) {
    val initHsv = remember(initialArgb) {
        val hsv = FloatArray(3)
        AndroidColor.colorToHSV(initialArgb.toInt(), hsv)
        hsv
    }
    var hue by remember { mutableFloatStateOf(initHsv[0]) }
    var sat by remember { mutableFloatStateOf(initHsv[1]) }
    var value by remember { mutableFloatStateOf(initHsv[2]) }

    val currentInt = AndroidColor.HSVToColor(floatArrayOf(hue, sat, value))
    val currentArgb = (currentInt.toLong() and 0xFFFFFFL) or 0xFF000000L
    val currentColor = Color(currentArgb)

    var hexInput by remember(currentArgb) { mutableStateOf("%06X".format(currentArgb and 0xFFFFFFL)) }
    var rInput by remember(currentArgb) { mutableStateOf(AndroidColor.red(currentInt).toString()) }
    var gInput by remember(currentArgb) { mutableStateOf(AndroidColor.green(currentInt).toString()) }
    var bInput by remember(currentArgb) { mutableStateOf(AndroidColor.blue(currentInt).toString()) }

    fun applyRgb(r: Int, g: Int, b: Int) {
        val hsv = FloatArray(3)
        AndroidColor.RGBToHSV(r.coerceIn(0, 255), g.coerceIn(0, 255), b.coerceIn(0, 255), hsv)
        hue = hsv[0]
        sat = hsv[1]
        value = hsv[2]
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                // Live color swatch preview
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(40.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(currentColor)
                            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(12.dp))
                    )
                    Text(
                        "#%06X".format(currentArgb and 0xFFFFFFL),
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 14.sp
                    )
                }

                // Draggable 2D Saturation / Value crosshair canvas
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(170.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .pointerInput(Unit) {
                            detectTapGestures { offset ->
                                sat = (offset.x / size.width).coerceIn(0f, 1f)
                                value = 1f - (offset.y / size.height).coerceIn(0f, 1f)
                            }
                        }
                        .pointerInput(Unit) {
                            detectDragGestures { change, _ ->
                                change.consume()
                                sat = (change.position.x / size.width).coerceIn(0f, 1f)
                                value = 1f - (change.position.y / size.height).coerceIn(0f, 1f)
                            }
                        }
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val baseHueColor = Color(AndroidColor.HSVToColor(floatArrayOf(hue, 1f, 1f)))
                        drawRect(brush = Brush.horizontalGradient(listOf(Color.White, baseHueColor)))
                        drawRect(brush = Brush.verticalGradient(listOf(Color.Transparent, Color.Black)))

                        val cx = sat * size.width
                        val cy = (1f - value) * size.height
                        drawCircle(color = Color.Black.copy(alpha = 0.55f), radius = 12.dp.toPx(), center = Offset(cx, cy), style = Stroke(width = 3.dp.toPx()))
                        drawCircle(color = Color.White, radius = 11.dp.toPx(), center = Offset(cx, cy), style = Stroke(width = 2.dp.toPx()))
                    }
                }

                // Rainbow Hue Slider
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(26.dp)
                        .clip(CircleShape)
                        .background(
                            Brush.horizontalGradient(
                                listOf(
                                    Color.Red, Color.Yellow, Color.Green,
                                    Color.Cyan, Color.Blue, Color.Magenta, Color.Red
                                )
                            )
                        )
                        .pointerInput(Unit) {
                            detectTapGestures { offset ->
                                hue = ((offset.x / size.width).coerceIn(0f, 1f)) * 360f
                            }
                        }
                        .pointerInput(Unit) {
                            detectDragGestures { change, _ ->
                                change.consume()
                                hue = ((change.position.x / size.width).coerceIn(0f, 1f)) * 360f
                            }
                        }
                ) {
                    Canvas(modifier = Modifier.fillMaxSize()) {
                        val hx = (hue / 360f).coerceIn(0f, 1f) * size.width
                        drawCircle(color = Color.White, radius = 9.dp.toPx(), center = Offset(hx, size.height / 2f), style = Stroke(width = 2.5.dp.toPx()))
                    }
                }

                // HEX input
                OutlinedTextField(
                    value = hexInput,
                    onValueChange = { raw ->
                        val cleaned = raw.removePrefix("#").filter { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }.take(6)
                        hexInput = cleaned
                        if (cleaned.length == 6) {
                            val parsed = cleaned.toLongOrNull(16)
                            if (parsed != null) {
                                val c = (parsed or 0xFF000000L).toInt()
                                applyRgb(AndroidColor.red(c), AndroidColor.green(c), AndroidColor.blue(c))
                            }
                        }
                    },
                    label = { Text("HEX") },
                    prefix = { Text("#") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                // RGB inputs
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = rInput,
                        onValueChange = { raw ->
                            rInput = raw.filter { it.isDigit() }.take(3)
                            val r = rInput.toIntOrNull()
                            val g = gInput.toIntOrNull()
                            val b = bInput.toIntOrNull()
                            if (r != null && g != null && b != null) applyRgb(r, g, b)
                        },
                        label = { Text("R") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = gInput,
                        onValueChange = { raw ->
                            gInput = raw.filter { it.isDigit() }.take(3)
                            val r = rInput.toIntOrNull()
                            val g = gInput.toIntOrNull()
                            val b = bInput.toIntOrNull()
                            if (r != null && g != null && b != null) applyRgb(r, g, b)
                        },
                        label = { Text("G") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedTextField(
                        value = bInput,
                        onValueChange = { raw ->
                            bInput = raw.filter { it.isDigit() }.take(3)
                            val r = rInput.toIntOrNull()
                            val g = gInput.toIntOrNull()
                            val b = bInput.toIntOrNull()
                            if (r != null && g != null && b != null) applyRgb(r, g, b)
                        },
                        label = { Text("B") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(currentArgb) }) { Text("Apply") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}
