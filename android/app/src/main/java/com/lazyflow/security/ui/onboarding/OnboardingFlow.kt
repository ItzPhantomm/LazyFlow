package com.lazyflow.security.ui.onboarding

import android.os.Build
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateDpAsState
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.pager.HorizontalPager
import androidx.compose.foundation.pager.rememberPagerState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AccessibilityNew
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lazyflow.security.ui.components.LazyFlowLogo
import com.lazyflow.security.ui.components.SpringPillButton
import com.lazyflow.security.ui.components.SpringTonalButton
import com.lazyflow.security.ui.theme.LfBrand
import kotlinx.coroutines.launch

data class PermissionStates(
    val notificationsGranted: Boolean,
    val allFilesGranted: Boolean,
    val vpnActive: Boolean,
    val accessibilityConnected: Boolean,
    val notifListenerConnected: Boolean,
    val shizukuGranted: Boolean = false
)

/**
 * Modern one-time 4-slide onboarding setup.
 * Appears ONLY after the boot animation on first launch; never reappears once completed.
 */
@Composable
fun OnboardingFlow(
    perms: PermissionStates,
    themeMode: String,
    onChangeTheme: (String) -> Unit,
    onRequestNotifications: () -> Unit,
    onOpenAllFilesAccess: () -> Unit,
    onToggleVpn: () -> Unit,
    onOpenAccessibility: () -> Unit,
    onOpenNotificationListener: () -> Unit,
    onConnectShizuku: () -> Unit = {},
    onComplete: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val pagerState = rememberPagerState(pageCount = { 4 })
    val scope = rememberCoroutineScope()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(cs.background)
            .statusBarsPadding()
            .navigationBarsPadding()
            .padding(horizontal = 20.dp, vertical = 14.dp)
    ) {
        // Top bar with Skip
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            LazyFlowLogo(size = 24.dp)
            Spacer(Modifier.width(8.dp))
            Text("LazyFlow", color = cs.onBackground, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.weight(1f))
            if (pagerState.currentPage < 3) {
                TextButton(onClick = onComplete) {
                    Text("Skip", color = cs.onSurfaceVariant, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                }
            }
        }

        // Main slides
        HorizontalPager(
            state = pagerState,
            modifier = Modifier.weight(1f).fillMaxWidth()
        ) { page ->
            when (page) {
                0 -> OnboardingHeroSlide()
                1 -> OnboardingCorePermsSlide(
                    perms = perms,
                    onRequestNotifications = onRequestNotifications,
                    onOpenAllFilesAccess = onOpenAllFilesAccess
                )
                2 -> OnboardingRealtimeSlide(
                    perms = perms,
                    onToggleVpn = onToggleVpn,
                    onOpenAccessibility = onOpenAccessibility,
                    onOpenNotificationListener = onOpenNotificationListener,
                    onConnectShizuku = onConnectShizuku
                )
                3 -> OnboardingThemeSlide(
                    themeMode = themeMode,
                    onChangeTheme = onChangeTheme
                )
            }
        }

        // Animated dot indicator + navigation buttons
        Column(
            modifier = Modifier.fillMaxWidth().padding(bottom = 8.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(18.dp)
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                repeat(4) { i ->
                    val active = pagerState.currentPage == i
                    val w by animateDpAsState(if (active) 24.dp else 8.dp, spring(stiffness = Spring.StiffnessMedium), label = "dotW")
                    val col by animateColorAsState(if (active) cs.primary else cs.outlineVariant, tween(200), label = "dotC")
                    Box(modifier = Modifier.height(8.dp).width(w).clip(CircleShape).background(col))
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                if (pagerState.currentPage > 0) {
                    SpringTonalButton(
                        text = "Back",
                        onClick = { scope.launch { pagerState.animateScrollToPage(pagerState.currentPage - 1) } }
                    )
                }
                SpringPillButton(
                    text = if (pagerState.currentPage == 3) "Get started" else "Continue",
                    onClick = {
                        if (pagerState.currentPage < 3) {
                            scope.launch { pagerState.animateScrollToPage(pagerState.currentPage + 1) }
                        } else {
                            onComplete()
                        }
                    },
                    modifier = Modifier.weight(1f)
                )
            }
        }
    }
}

@Composable
private fun OnboardingHeroSlide() {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier.fillMaxSize().padding(horizontal = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        LazyFlowLogo(size = 84.dp)
        Spacer(Modifier.height(24.dp))
        Text(
            "Thanks for downloading LazyFlow",
            color = cs.onBackground,
            fontSize = 27.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.6).sp,
            textAlign = TextAlign.Center
        )
        Spacer(Modifier.height(10.dp))
        Box(
            modifier = Modifier
                .clip(CircleShape)
                .background(cs.primaryContainer.copy(alpha = 0.72f))
                .padding(horizontal = 14.dp, vertical = 6.dp)
        ) {
            Text(
                "From the developer of FluentFlow",
                color = cs.onPrimaryContainer,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold
            )
        }
        Spacer(Modifier.height(14.dp))
        Text(
            "Fast, privacy-first protection powered by an offline Rust engine, optional Shizuku cross-checking, and optional VirusTotal verification — free and open source forever.",
            color = cs.onSurfaceVariant,
            fontSize = 14.sp,
            lineHeight = 21.sp,
            textAlign = TextAlign.Center
        )
    }
}

@Composable
private fun OnboardingCorePermsSlide(
    perms: PermissionStates,
    onRequestNotifications: () -> Unit,
    onOpenAllFilesAccess: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier.fillMaxSize().padding(top = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Text("Core permissions", color = cs.onBackground, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp)
        Text(
            "Grant only what you want. You can change or finish these anytime inside Settings.",
            color = cs.onSurfaceVariant,
            fontSize = 14.sp,
            lineHeight = 20.sp
        )
        Spacer(Modifier.height(6.dp))
        OnboardingPermCard(
            icon = Icons.Rounded.NotificationsActive,
            title = "Threat alerts",
            subtitle = "Shows real-time warnings when a scam link or suspicious message appears.",
            granted = perms.notificationsGranted,
            actionLabel = "Allow",
            onClick = onRequestNotifications
        )
        OnboardingPermCard(
            icon = Icons.Rounded.FolderOpen,
            title = "All files access",
            subtitle = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R)
                "Enables full storage malware scanning of APKs, downloads, and scripts (read-only)."
            else
                "Optional deep storage scan support.",
            granted = perms.allFilesGranted,
            actionLabel = "Enable",
            onClick = onOpenAllFilesAccess
        )
    }
}

@Composable
private fun OnboardingRealtimeSlide(
    perms: PermissionStates,
    onToggleVpn: () -> Unit,
    onOpenAccessibility: () -> Unit,
    onOpenNotificationListener: () -> Unit,
    onConnectShizuku: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier.fillMaxSize().padding(top = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text("Real-time guards", color = cs.onBackground, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp)
        Text(
            "Every guard runs locally on your phone with zero HTTPS interception and zero data uploads.",
            color = cs.onSurfaceVariant,
            fontSize = 14.sp,
            lineHeight = 20.sp
        )
        Spacer(Modifier.height(4.dp))
        OnboardingPermCard(
            icon = Icons.Rounded.Dns,
            title = "Local DNS Shield (VPN)",
            subtitle = "Blocks phishing, mining pools, ads, sponsors & trackers with Smart DNS rotation.",
            granted = perms.vpnActive,
            actionLabel = "Turn on",
            onClick = onToggleVpn
        )
        OnboardingPermCard(
            icon = Icons.Rounded.AccessibilityNew,
            title = "Accessibility Link Guard",
            subtitle = "Read-only phishing URL detector while browsing. Never reads passwords.",
            granted = perms.accessibilityConnected,
            actionLabel = "Open",
            onClick = onOpenAccessibility
        )
        OnboardingPermCard(
            icon = Icons.Rounded.Shield,
            title = "Message Scam Guard",
            subtitle = "Checks incoming notifications locally for OTP & crypto scam lures.",
            granted = perms.notifListenerConnected,
            actionLabel = "Open",
            onClick = onOpenNotificationListener
        )
        OnboardingPermCard(
            icon = Icons.Rounded.Shield,
            title = "Shizuku (optional)",
            subtitle = "Deeper read-only sideloaded-app & live CPU miner cross-checks without root.",
            granted = perms.shizukuGranted,
            actionLabel = "Connect",
            onClick = onConnectShizuku
        )
    }
}

@Composable
private fun OnboardingThemeSlide(
    themeMode: String,
    onChangeTheme: (String) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = Modifier.fillMaxSize().padding(top = 24.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Icon(Icons.Rounded.Palette, contentDescription = null, tint = cs.primary, modifier = Modifier.size(34.dp))
        Text("Choose your look", color = cs.onBackground, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp)
        Text(
            "Pick Material You wallpaper colors, classic Dark, crisp Light, or calm Green.",
            color = cs.onSurfaceVariant,
            fontSize = 14.sp,
            lineHeight = 20.sp
        )
        Spacer(Modifier.height(8.dp))
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            listOf(
                Triple("dynamic", "Auto (Wallpaper)", "Matches your Android Material You palette"),
                Triple("dark", "Dark", "Deep slate blue with high readability"),
                Triple("green", "Green", "Calm emerald security instrument"),
                Triple("light", "Light", "Clean bright daylight interface")
            ).forEach { (id, title, sub) ->
                val selected = themeMode == id
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(if (selected) cs.primaryContainer else cs.surface)
                        .border(1.dp, if (selected) cs.primary else cs.outlineVariant, RoundedCornerShape(LfBrand.RadiusCard))
                        .clickable { onChangeTheme(id) }
                        .padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(title, color = if (selected) cs.onPrimaryContainer else cs.onSurface, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(sub, color = if (selected) cs.onPrimaryContainer.copy(alpha = 0.8f) else cs.onSurfaceVariant, fontSize = 12.sp)
                    }
                    if (selected) {
                        Icon(Icons.Rounded.CheckCircle, contentDescription = null, tint = cs.primary)
                    }
                }
            }
        }
    }
}

@Composable
private fun OnboardingPermCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    granted: Boolean,
    actionLabel: String,
    onClick: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(LfBrand.RadiusCard))
            .background(cs.surface)
            .clickable(enabled = !granted, onClick = onClick)
            .padding(16.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(42.dp)
                .clip(CircleShape)
                .background(if (granted) cs.secondary.copy(alpha = 0.16f) else cs.primaryContainer),
            contentAlignment = Alignment.Center
        ) {
            Icon(
                imageVector = if (granted) Icons.Rounded.CheckCircle else icon,
                contentDescription = null,
                tint = if (granted) cs.secondary else cs.primary,
                modifier = Modifier.size(21.dp)
            )
        }
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = cs.onSurface, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Spacer(Modifier.height(2.dp))
            Text(subtitle, color = cs.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
        }
        Spacer(Modifier.width(10.dp))
        if (granted) {
            Text("Enabled", style = com.lazyflow.security.ui.theme.themedStatusTextStyle(12.sp, FontWeight.SemiBold))
        } else {
            Box(
                modifier = Modifier
                    .clip(CircleShape)
                    .background(cs.primary)
                    .padding(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text(actionLabel, color = cs.onPrimary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}
