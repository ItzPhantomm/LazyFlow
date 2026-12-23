package com.lazyflow.security.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.BatteryChargingFull
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CleaningServices
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Memory
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lazyflow.security.core.DeviceHealthReport
import com.lazyflow.security.ui.theme.LfBrand

/**
 * Xiaomi Security-inspired in-place expandable Home scan panel.
 * Runs sequential real checks right on Home without switching tabs, then displays
 * an expandable detailed report covering Apps, Battery Health, RAM, Cleanable Cache, and Mining Log.
 */
@Composable
fun HomeScanPanel(
    visible: Boolean,
    isRunning: Boolean,
    stepIndex: Int, // 0..4
    statusText: String,
    progress: Float,
    report: DeviceHealthReport?,
    onClearCache: () -> Unit,
    onDismiss: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    var detailsExpanded by remember { mutableStateOf(true) }
    val smoothProg by animateFloatAsState(progress.coerceIn(0f, 1f), tween(260), label = "homeScanProg")
    val chev by animateFloatAsState(if (detailsExpanded) 180f else 0f, spring(stiffness = Spring.StiffnessMedium), label = "panelChev")

    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(tween(240)) + expandVertically(spring(dampingRatio = Spring.DampingRatioLowBouncy)),
        exit = fadeOut(tween(180)) + shrinkVertically()
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                .clip(RoundedCornerShape(LfBrand.RadiusHero))
                .background(cs.surface)
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { detailsExpanded = !detailsExpanded },
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .background(if (isRunning) cs.primaryContainer else cs.secondary.copy(alpha = 0.16f)),
                    contentAlignment = Alignment.Center
                ) {
                    if (isRunning) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            color = cs.primary,
                            strokeWidth = 2.5.dp
                        )
                    } else {
                        Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = cs.secondary, modifier = Modifier.size(22.dp))
                    }
                }
                Spacer(Modifier.width(12.dp))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (isRunning) "Optimizing & scanning..." else "Device health report",
                        color = cs.onSurface,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        text = if (isRunning) statusText else "Completed in ${report?.durationMs ?: 0} ms · tap to toggle details",
                        color = cs.onSurfaceVariant,
                        fontSize = 12.sp
                    )
                }
                Icon(
                    Icons.Rounded.ExpandMore,
                    contentDescription = null,
                    tint = cs.onSurfaceVariant,
                    modifier = Modifier.size(20.dp).rotate(chev)
                )
            }

            if (isRunning) {
                LinearProgressIndicator(
                    progress = { smoothProg },
                    modifier = Modifier.fillMaxWidth().height(6.dp),
                    color = cs.primary,
                    trackColor = cs.surfaceContainerHigh,
                    strokeCap = StrokeCap.Round
                )
            }

            AnimatedVisibility(visible = detailsExpanded) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    CheckStepRow(
                        Icons.Rounded.VerifiedUser,
                        "Security & app audit",
                        if (report != null) "${report.appsAudited} apps checked · ${report.riskyAppsCount} to review" else "Scanning installed apps...",
                        done = stepIndex >= 1,
                        active = isRunning && stepIndex == 0
                    )
                    CheckStepRow(
                        Icons.Rounded.BatteryChargingFull,
                        "Battery & thermal health",
                        if (report != null) "${report.batteryHealthLabel} · ${report.batteryLevelPct}% · ${"%.1f".format(report.batteryTempC)}°C · ${report.batteryVoltageMv} mV" else "Inspecting battery sensors...",
                        done = stepIndex >= 2,
                        active = isRunning && stepIndex == 1
                    )
                    CheckStepRow(
                        Icons.Rounded.Memory,
                        "Memory (RAM) usage",
                        if (report != null) "${report.ramUsedMb} / ${report.ramTotalMb} MB used (${report.ramAvailMb} MB free)" else "Reading memory telemetry...",
                        done = stepIndex >= 3,
                        active = isRunning && stepIndex == 2
                    )
                    CheckStepRow(
                        Icons.Rounded.CleaningServices,
                        "Cleanable temp cache",
                        if (report != null) "${formatBytes(report.cleanableCacheBytes)} app temp cache ready to clear" else "Measuring cache size...",
                        done = stepIndex >= 4,
                        active = isRunning && stepIndex == 3
                    )
                    CheckStepRow(
                        Icons.Rounded.Security,
                        "Cryptomining & threat log",
                        if (report != null) {
                            if (report.miningPoolHits == 0) "Clean · 0 mining-pool DNS contacts logged"
                            else "${report.miningPoolHits} mining-pool attempt(s) blocked"
                        } else "Checking DNS & thermal log...",
                        done = !isRunning && report != null,
                        active = isRunning && stepIndex == 4
                    )

                    if (!isRunning && report != null) {
                        Row(
                            modifier = Modifier.fillMaxWidth().padding(top = 4.dp),
                            horizontalArrangement = Arrangement.End
                        ) {
                            if (report.cleanableCacheBytes > 0) {
                                TextButton(onClick = onClearCache) {
                                    Text("Clear cache", color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                }
                            }
                            TextButton(onClick = onDismiss) {
                                Text("Close", color = cs.onSurfaceVariant, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CheckStepRow(
    icon: ImageVector,
    title: String,
    detail: String,
    done: Boolean,
    active: Boolean
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(LfBrand.RadiusInner))
            .background(cs.surfaceContainer)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(
            imageVector = if (done) Icons.Rounded.CheckCircle else icon,
            contentDescription = null,
            tint = when {
                done -> cs.secondary
                active -> cs.primary
                else -> cs.onSurfaceVariant
            },
            modifier = Modifier.size(18.dp)
        )
        Spacer(Modifier.width(10.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            Text(
                text = detail,
                style = TextStyle(color = cs.onSurfaceVariant, fontSize = 11.sp, fontFeatureSettings = "tnum")
            )
        }
    }
}

fun formatBytes(bytes: Long): String {
    return when {
        bytes < 1024L -> "$bytes B"
        bytes < 1024L * 1024L -> "${"%.1f".format(bytes / 1024f)} KB"
        else -> "${"%.2f".format(bytes / (1024f * 1024f))} MB"
    }
}
