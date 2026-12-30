package com.lazyflow.security

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColor
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.OpenInNew
import androidx.compose.material.icons.rounded.AccessibilityNew
import androidx.compose.material.icons.rounded.Block
import androidx.compose.material.icons.rounded.Bolt
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Home
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Link
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.NotificationsActive
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.PrivacyTip
import androidx.compose.material.icons.rounded.Radar
import androidx.compose.material.icons.rounded.Router
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Star
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.lazyflow.security.core.AllFilesScanReport
import com.lazyflow.security.core.DeviceHealthReport
import com.lazyflow.security.core.DnsBlockEntry
import com.lazyflow.security.core.EngineInfo
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.core.PermissionHelper
import com.lazyflow.security.core.QuarantineEntry
import com.lazyflow.security.core.ScanEvent
import com.lazyflow.security.core.ScanSummary
import com.lazyflow.security.core.ScanVerdict
import com.lazyflow.security.data.FeedUpdater
import com.lazyflow.security.data.SecurityStore
import com.lazyflow.security.realtime.LazyFlowAccessibilityService
import com.lazyflow.security.realtime.LazyFlowNotificationListener
import com.lazyflow.security.scanner.SecurityScanner
import com.lazyflow.security.ui.components.BootSplash
import com.lazyflow.security.ui.components.HeroHalo
import com.lazyflow.security.ui.components.HomeScanPanel
import com.lazyflow.security.ui.components.LazyFlowLogo
import com.lazyflow.security.ui.components.SignalPill
import com.lazyflow.security.ui.components.SlidingNavBar
import com.lazyflow.security.ui.components.SpringPillButton
import com.lazyflow.security.ui.components.SpringTonalButton
import com.lazyflow.security.ui.components.StaggerItem
import com.lazyflow.security.ui.components.UpdateDialog
import com.lazyflow.security.ui.components.VerdictChip
import com.lazyflow.security.ui.components.VisibleSwitch
import com.lazyflow.security.ui.components.formatBytes
import com.lazyflow.security.update.AppUpdater
import com.lazyflow.security.update.ReleaseInfo
import com.lazyflow.security.update.UpdateDownloadState
import com.lazyflow.security.ui.onboarding.OnboardingFlow
import com.lazyflow.security.ui.onboarding.PermissionStates
import com.lazyflow.security.ui.screens.PasswordVaultScreen
import com.lazyflow.security.ui.theme.LazyFlowTheme
import com.lazyflow.security.ui.theme.LfBrand
import com.lazyflow.security.vpn.LocalDnsShieldService
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : FragmentActivity() {
    private fun hideStatusBar() {
        val controller = androidx.core.view.WindowCompat.getInsetsController(window, window.decorView)
        controller.systemBarsBehavior =
            androidx.core.view.WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        controller.hide(androidx.core.view.WindowInsetsCompat.Type.statusBars())
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) hideStatusBar()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        hideStatusBar()
        com.lazyflow.security.realtime.DownloadWatcher.start(applicationContext)
        setContent {
            val context = LocalContext.current
            val store = remember { SecurityStore(context) }
            var themeMode by remember { mutableStateOf(store.getThemeMode()) }
            var showBootSplash by remember { mutableStateOf(true) }
            var showOnboarding by remember { mutableStateOf(!store.isOnboardingDone()) }
            var showAppreciation by remember { mutableStateOf(store.isAppreciationPopupEnabled()) }
            var customPrimary by remember { mutableStateOf(store.getCustomPrimaryColor()) }
            var customSecondary by remember { mutableStateOf(store.getCustomSecondaryColor()) }
            var customAccent by remember { mutableStateOf(store.getCustomAccentColor()) }
            var gradientEnabled by remember { mutableStateOf(store.isCustomGradientEnabled()) }
            var gradientStops by remember { mutableStateOf(store.getCustomGradientStops()) }
            var gradientAngle by remember { mutableFloatStateOf(store.getCustomGradientAngle()) }
            var permTick by remember { mutableIntStateOf(0) }

            val privacyMonitor = remember {
                com.lazyflow.security.realtime.PrivacyShieldMonitor(context, store) { _, _, _ ->
                    permTick++
                }
            }
            androidx.compose.runtime.DisposableEffect(Unit) {
                privacyMonitor.start()
                onDispose { privacyMonitor.stop() }
            }

            val notifLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.RequestPermission()
            ) { permTick++ }

            val vpnLauncher = rememberLauncherForActivityResult(
                ActivityResultContracts.StartActivityForResult()
            ) { res ->
                if (res.resultCode == Activity.RESULT_OK) {
                    ContextCompat.startForegroundService(context, Intent(context, LocalDnsShieldService::class.java))
                }
                permTick++
            }

            val lifecycleOwner = androidx.lifecycle.compose.LocalLifecycleOwner.current
            androidx.compose.runtime.DisposableEffect(lifecycleOwner) {
                val obs = androidx.lifecycle.LifecycleEventObserver { _, event ->
                    if (event == androidx.lifecycle.Lifecycle.Event.ON_RESUME) {
                        permTick++
                    }
                }
                lifecycleOwner.lifecycle.addObserver(obs)
                onDispose { lifecycleOwner.lifecycle.removeObserver(obs) }
            }

            val perms = remember(permTick) {
                PermissionStates(
                    notificationsGranted = PermissionHelper.isNotificationsGranted(context),
                    allFilesGranted = PermissionHelper.isAllFilesGranted(),
                    vpnActive = PermissionHelper.isVpnActive(),
                    accessibilityConnected = PermissionHelper.isAccessibilityEnabled(context),
                    notifListenerConnected = PermissionHelper.isNotificationListenerEnabled(context),
                    shizukuGranted = com.lazyflow.security.shizuku.ShizukuGuard.status(context).granted
                )
            }

            LazyFlowTheme(
                themeMode = themeMode,
                customPrimary = Color(customPrimary),
                customSecondary = Color(customSecondary),
                customAccent = Color(customAccent),
                gradientEnabled = gradientEnabled,
                gradientStops = gradientStops.map { Color(it) },
                gradientAngle = gradientAngle
            ) {
                when {
                    showBootSplash -> BootSplash(onFinished = { showBootSplash = false })
                    showOnboarding -> OnboardingFlow(
                        perms = perms,
                        themeMode = themeMode,
                        onChangeTheme = { mode -> themeMode = mode; store.setThemeMode(mode) },
                        onRequestNotifications = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            }
                        },
                        onOpenAllFilesAccess = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                runCatching {
                                    context.startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                                        data = Uri.parse("package:${context.packageName}")
                                    })
                                }
                            }
                            permTick++
                        },
                        onToggleVpn = {
                            val prepare = VpnService.prepare(context)
                            if (prepare != null) vpnLauncher.launch(prepare)
                            else {
                                ContextCompat.startForegroundService(context, Intent(context, LocalDnsShieldService::class.java))
                                permTick++
                            }
                        },
                        onOpenAccessibility = {
                            runCatching { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                            permTick++
                        },
                        onOpenNotificationListener = {
                            runCatching { context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
                            permTick++
                        },
                        onConnectShizuku = {
                            val st = com.lazyflow.security.shizuku.ShizukuGuard.status(context)
                            if (st.running) {
                                com.lazyflow.security.shizuku.ShizukuGuard.requestPermission { permTick++ }
                            } else if (st.installed) {
                                runCatching {
                                    context.packageManager.getLaunchIntentForPackage(com.lazyflow.security.shizuku.ShizukuGuard.SHIZUKU_PKG)
                                        ?.let { context.startActivity(it) }
                                }
                            }
                            permTick++
                        },
                        onComplete = {
                            store.setOnboardingDone(true)
                            showOnboarding = false
                        }
                    )
                    else -> Box(modifier = Modifier.fillMaxSize()) {
                        LazyFlowApp(
                            store = store,
                            themeMode = themeMode,
                            onChangeTheme = { mode ->
                                themeMode = mode
                                store.setThemeMode(mode)
                            },
                            customPrimary = customPrimary,
                            customSecondary = customSecondary,
                            customAccent = customAccent,
                            onChangeCustomPrimary = { customPrimary = it; store.setCustomPrimaryColor(it); themeMode = "custom"; store.setThemeMode("custom") },
                            onChangeCustomSecondary = { customSecondary = it; store.setCustomSecondaryColor(it); themeMode = "custom"; store.setThemeMode("custom") },
                            onChangeCustomAccent = { customAccent = it; store.setCustomAccentColor(it); themeMode = "custom"; store.setThemeMode("custom") },
                            gradientEnabled = gradientEnabled,
                            onChangeGradientEnabled = { gradientEnabled = it; store.setCustomGradientEnabled(it) },
                            gradientStops = gradientStops,
                            gradientAngle = gradientAngle,
                            onChangeGradientStops = { gradientStops = it; store.setCustomGradientStops(it) },
                            onChangeGradientAngle = { gradientAngle = it; store.setCustomGradientAngle(it) },
                            perms = perms,
                        onRequestNotifications = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                                notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                            }
                        },
                        onOpenAllFilesAccess = {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                runCatching {
                                    context.startActivity(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
                                        data = Uri.parse("package:${context.packageName}")
                                    })
                                }
                            }
                            permTick++
                        }
                    )
                        if (showAppreciation) {
                            com.lazyflow.security.ui.components.AppreciationDialog(
                                onStarRepo = {
                                    runCatching {
                                        context.startActivity(
                                            Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/ItzPhantomm/LazyFlow"))
                                        )
                                    }
                                    showAppreciation = false
                                },
                                onShare = {
                                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                        type = "text/plain"
                                        putExtra(
                                            Intent.EXTRA_TEXT,
                                            "Check out LazyFlow — free, open-source Android antivirus, anti-scam, DNS shield & password vault powered by Rust!\nhttps://github.com/ItzPhantomm/LazyFlow/releases/latest"
                                        )
                                    }
                                    runCatching { context.startActivity(Intent.createChooser(shareIntent, "Share LazyFlow")) }
                                    showAppreciation = false
                                },
                                onDismiss = { showAppreciation = false }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LazyFlowApp(
    store: SecurityStore,
    themeMode: String,
    onChangeTheme: (String) -> Unit,
    customPrimary: Long,
    customSecondary: Long,
    customAccent: Long,
    onChangeCustomPrimary: (Long) -> Unit,
    onChangeCustomSecondary: (Long) -> Unit,
    onChangeCustomAccent: (Long) -> Unit,
    gradientEnabled: Boolean,
    onChangeGradientEnabled: (Boolean) -> Unit,
    gradientStops: List<Long>,
    gradientAngle: Float,
    onChangeGradientStops: (List<Long>) -> Unit,
    onChangeGradientAngle: (Float) -> Unit,
    perms: PermissionStates,
    onRequestNotifications: () -> Unit,
    onOpenAllFilesAccess: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val scanner = remember { SecurityScanner(context, store) }
    val engineInfo = remember { NativeEngine.engineInfo() }

    val navItems = remember {
        listOf(
            "Home" to Icons.Rounded.Home,
            "Scan" to Icons.Rounded.Radar,
            "Vault" to Icons.Rounded.Lock,
            "Settings" to Icons.Rounded.Settings
        )
    }

    var activeIndex by remember { mutableIntStateOf(0) }
    var scanSubTab by remember { mutableIntStateOf(0) } // 0 = Apps & Files, 1 = Scam & Links
    var isScanning by remember { mutableStateOf(false) }
    var scanProgress by remember { mutableFloatStateOf(0f) }
    var scanLabel by remember { mutableStateOf("") }
    var scanResults by remember { mutableStateOf<List<ScanVerdict>>(emptyList()) }
    var fileResult by remember { mutableStateOf<Pair<ScanVerdict, ByteArray?>?>(null) }
    var allFilesReport by remember { mutableStateOf<AllFilesScanReport?>(null) }
    var homePanelVisible by remember { mutableStateOf(false) }
    var homeScanStep by remember { mutableIntStateOf(0) }
    var homeScanStatus by remember { mutableStateOf("") }
    var homeReport by remember { mutableStateOf<DeviceHealthReport?>(null) }
    var includeSystemApps by remember { mutableStateOf(false) }
    var lastSummary by remember { mutableStateOf(store.getLastSummary()) }
    var events by remember { mutableStateOf(store.getEvents()) }
    var vpnActive by remember { mutableStateOf(LocalDnsShieldService.isRunning.get()) }
    var realtimeEnabled by remember { mutableStateOf(store.isRealtimeProtectionEnabled()) }
    var adBlockEnabled by remember { mutableStateOf(store.isAdBlockerEnabled()) }
    var sponsorBlockEnabled by remember { mutableStateOf(store.isSponsorBlockerEnabled()) }
    var dnsRotatorEnabled by remember { mutableStateOf(store.isDnsRotatorEnabled()) }
    var customDns by remember { mutableStateOf(store.getCustomDns()) }
    var privacyEnhancerEnabled by remember { mutableStateOf(store.isPrivacyEnhancerEnabled()) }
    var ipProxyEndpoint by remember { mutableStateOf(store.getIpProxyEndpoint()) }
    var nsfwEnabled by remember { mutableStateOf(store.isNsfwBlockEnabled()) }
    var pingOptEnabled by remember { mutableStateOf(store.isPingOptimizerEnabled()) }
    var autoRejectCookies by remember { mutableStateOf(store.isAutoRejectCookiesEnabled()) }
    var browserShieldEnabled by remember { mutableStateOf(store.isBrowserShieldEnabled()) }
    var overlayGuardEnabled by remember { mutableStateOf(store.isScreenOverlayGuardEnabled()) }
    var fakeFpProfile by remember { mutableStateOf(store.getFakeFingerprintSeed()) }
    var pingResults by remember { mutableStateOf<List<Triple<String, String, Long>>>(emptyList()) }
    var isBenchmarkingDns by remember { mutableStateOf(false) }
    var liveFeedDomains by remember { mutableIntStateOf(FeedUpdater.loadCachedFeeds(context)) }
    var isUpdatingFeeds by remember { mutableStateOf(false) }
    var feedStatusText by remember { mutableStateOf("") }
    var autoFeedUpdateEnabled by remember { mutableStateOf(store.isAutoFeedUpdateEnabled()) }
    var dnsBypassPackages by remember { mutableStateOf(store.getDnsBypassPackages()) }
    var pendingRelease by remember { mutableStateOf<ReleaseInfo?>(null) }
    var pendingReleaseIsNewer by remember { mutableStateOf(false) }
    var updateDownloadState by remember { mutableStateOf(UpdateDownloadState()) }
    var isCheckingUpdate by remember { mutableStateOf(false) }
    var updateStatusText by remember { mutableStateOf("") }
    var dnsBlocks by remember { mutableStateOf(store.getDnsBlocks()) }

    // Silent one-shot GitHub update check on app launch (zero telemetry).
    LaunchedEffect(Unit) {
        val res = AppUpdater.fetchLatestRelease(BuildConfig.VERSION_NAME, onlyIfNewer = true)
        res.getOrNull()?.let { rel ->
            pendingRelease = rel
            pendingReleaseIsNewer = true
            updateDownloadState = UpdateDownloadState()
        }
    }
    var quarantine by remember { mutableStateOf(store.getQuarantine()) }
    var allowlist by remember { mutableStateOf(store.getAllowlist()) }
    var minerVerdict by remember { mutableStateOf(scanner.sampleMinerTelemetry()) }
    var batteryTemp by remember { mutableFloatStateOf(scanner.readBatteryTempC()) }
    var refreshTick by remember { mutableIntStateOf(0) }

    LaunchedEffect(refreshTick) {
        events = store.getEvents()
        dnsBlocks = store.getDnsBlocks()
        quarantine = store.getQuarantine()
        allowlist = store.getAllowlist()
        vpnActive = LocalDnsShieldService.isRunning.get()
        batteryTemp = scanner.readBatteryTempC()
        minerVerdict = scanner.sampleMinerTelemetry()
    }

    fun startHomeQuickScan() {
        if (isScanning) return
        homePanelVisible = true
        isScanning = true
        homeScanStep = 0
        scanProgress = 0.08f
        homeScanStatus = "Auditing installed apps..."
        scope.launch {
            val started = System.currentTimeMillis()
            val results = scanner.scanInstalledApps(includeSystemApps) { current, total, label ->
                scanProgress = (current.toFloat() / total.toFloat()) * 0.55f
                homeScanStatus = "App audit: $label"
            }
            val risky = results.count { it.isRisky }
            scanResults = results

            homeScanStep = 1
            scanProgress = 0.68f
            homeScanStatus = "Reading battery health & temperature..."
            kotlinx.coroutines.delay(260)

            homeScanStep = 2
            scanProgress = 0.80f
            homeScanStatus = "Analyzing memory (RAM) pressure..."
            kotlinx.coroutines.delay(260)

            homeScanStep = 3
            scanProgress = 0.90f
            homeScanStatus = "Measuring cleanable temp cache..."
            kotlinx.coroutines.delay(220)

            homeScanStep = 4
            scanProgress = 0.97f
            homeScanStatus = "Checking cryptomining & DNS log..."
            kotlinx.coroutines.delay(200)

            val duration = System.currentTimeMillis() - started
            homeReport = scanner.collectDeviceHealth(results.size, risky, duration)
            val summary = ScanSummary(results.size, results.size, if (fileResult != null) 1 else 0, risky, duration, System.currentTimeMillis())
            store.saveLastSummary(summary)
            lastSummary = summary
            store.logEvent(
                if (risky == 0) "Home Smart Scan clean" else "$risky app(s) to review",
                "${results.size} apps · RAM ${homeReport?.ramAvailMb ?: 0} MB free · ${"%.1f".format(homeReport?.batteryTempC ?: 0f)}°C",
                if (risky == 0) "clean" else "caution"
            )
            if (store.isAutoShizukuDeepScanEnabled() && com.lazyflow.security.shizuku.ShizukuGuard.status(context).granted) {
                scanLabel = "Running Shizuku deep audit..."
                val shz = com.lazyflow.security.shizuku.ShizukuGuard.runReadOnlyAudit(context, allowlist)
                store.logEvent(
                    if (shz.minerPortHits.isNotEmpty()) "Shizuku miner-port alert" else "Shizuku deep audit done",
                    shz.summary,
                    if (shz.minerPortHits.isNotEmpty() || shz.highCpuProcesses.isNotEmpty()) "caution" else "clean"
                )
            }
            scanProgress = 1f
            isScanning = false
            refreshTick++
        }
    }

    fun startAppScan() {
        if (isScanning) return
        activeIndex = 1
        isScanning = true
        scanProgress = 0f
        scanLabel = "Preparing read-only audit..."
        scope.launch {
            val started = System.currentTimeMillis()
            val results = scanner.scanInstalledApps(includeSystemApps) { current, total, label ->
                scanProgress = current.toFloat() / total.toFloat()
                scanLabel = label
            }
            val duration = System.currentTimeMillis() - started
            val risky = results.count { it.isRisky }
            scanResults = results
            val summary = ScanSummary(results.size, results.size, if (fileResult != null) 1 else 0, risky, duration, System.currentTimeMillis())
            store.saveLastSummary(summary)
            lastSummary = summary
            store.logEvent(
                if (risky == 0) "Smart Scan clean" else "$risky item(s) to review",
                "${results.size} apps audited in ${duration} ms",
                if (risky == 0) "clean" else "caution"
            )
            if (store.isAutoShizukuDeepScanEnabled() && com.lazyflow.security.shizuku.ShizukuGuard.status(context).granted) {
                scanLabel = "Running Shizuku deep audit..."
                val shz = com.lazyflow.security.shizuku.ShizukuGuard.runReadOnlyAudit(context, allowlist)
                store.logEvent(
                    if (shz.minerPortHits.isNotEmpty()) "Shizuku miner-port alert" else "Shizuku deep audit done",
                    shz.summary,
                    if (shz.minerPortHits.isNotEmpty() || shz.highCpuProcesses.isNotEmpty()) "caution" else "clean"
                )
            }
            isScanning = false
            refreshTick++
        }
    }

    fun startAllFilesScan() {
        if (isScanning) return
        if (!perms.allFilesGranted) {
            onOpenAllFilesAccess()
            return
        }
        activeIndex = 1
        isScanning = true
        scanProgress = 0f
        scanLabel = "Walking storage (read-only)..."
        scope.launch {
            val report = scanner.scanAllFilesReport { current, total, label ->
                scanProgress = current.toFloat() / total.toFloat()
                scanLabel = "$current / $total · $label"
            }
            allFilesReport = report
            scanResults = report.findings
            store.logEvent(
                if (report.findings.isEmpty()) "All-files scan clean" else "All-files scan found ${report.findings.size} item(s)",
                "${report.filesScanned} files (${formatBytes(report.bytesScanned)}) in ${report.durationMs} ms",
                if (report.findings.isEmpty()) "clean" else "caution"
            )
            isScanning = false
            refreshTick++
        }
    }

    val filePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                activeIndex = 1
                isScanning = true
                scanLabel = "Inspecting file offline..."
                val res = scanner.scanDocumentUri(uri)
                fileResult = res
                val v = res.first
                store.logEvent("File scanned: ${v.displayLabel}", "${v.summary} (${v.latencyUs} us)", v.level)
                isScanning = false
                refreshTick++
            }
        }
    }

    val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            ContextCompat.startForegroundService(context, Intent(context, LocalDnsShieldService::class.java))
            vpnActive = true
            refreshTick++
        }
    }

    fun toggleVpn() {
        if (vpnActive) {
            store.setDnsShieldDesired(false)
            context.startService(Intent(context, LocalDnsShieldService::class.java).apply { action = LocalDnsShieldService.ACTION_STOP })
            vpnActive = false
            store.logEvent("DNS Shield paused", "Local filtering stopped", "info")
            refreshTick++
        } else {
            val prepare = VpnService.prepare(context)
            if (prepare != null) vpnPermission.launch(prepare)
            else {
                store.setDnsShieldDesired(true)
                ContextCompat.startForegroundService(context, Intent(context, LocalDnsShieldService::class.java))
                vpnActive = true
                refreshTick++
            }
        }
    }

    val cs = MaterialTheme.colorScheme
    val showRel = pendingRelease
    if (showRel != null) {
        UpdateDialog(
            currentVersion = BuildConfig.VERSION_NAME,
            release = showRel,
            isUpdateAvailable = pendingReleaseIsNewer,
            downloadState = updateDownloadState,
            onUpdateNow = {
                scope.launch {
                    AppUpdater.downloadAndInstallApk(context, showRel) { st ->
                        updateDownloadState = st
                    }
                }
            },
            onViewOnGitHub = {
                runCatching {
                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(showRel.htmlUrl)))
                }
            },
            onDismiss = { pendingRelease = null }
        )
    }

    Scaffold(
        containerColor = cs.background,
        topBar = {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(horizontal = LfBrand.ScreenPad, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                LazyFlowLogo(size = 26.dp)
                Spacer(Modifier.width(10.dp))
                Text(
                    text = "LazyFlow",
                    color = cs.onBackground,
                    fontSize = 20.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.4).sp
                )
                Spacer(Modifier.weight(1f))
                Box(
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(cs.surfaceContainer)
                        .padding(horizontal = 10.dp, vertical = 5.dp)
                ) {
                    Text(
                        text = "v${BuildConfig.VERSION_NAME}",
                        color = cs.primary,
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }
        },
        bottomBar = {
            SlidingNavBar(
                items = navItems,
                selectedIndex = activeIndex,
                onSelect = { activeIndex = it; refreshTick++ }
            )
        }
    ) { padding ->
        AnimatedContent(
            targetState = activeIndex,
            transitionSpec = {
                val forward = targetState >= initialState
                (slideInHorizontally(tween(260)) { w -> if (forward) w / 5 else -w / 5 } + fadeIn(tween(220))) togetherWith
                    (slideOutHorizontally(tween(200)) { w -> if (forward) -w / 7 else w / 7 } + fadeOut(tween(160)))
            },
            label = "pageSlide",
            modifier = Modifier.fillMaxSize().padding(padding)
        ) { idx ->
            when (idx) {
                0 -> HomeScreen(
                    isScanning = isScanning,
                    vpnActive = vpnActive,
                    realtimeEnabled = realtimeEnabled,
                    adBlockEnabled = adBlockEnabled,
                    sponsorBlockEnabled = sponsorBlockEnabled,
                    lastSummary = lastSummary,
                    engineInfo = engineInfo,
                    events = events,
                    riskyCount = scanResults.count { it.isRisky },
                    onStartScan = ::startHomeQuickScan,
                    homePanelVisible = homePanelVisible,
                    homeScanStep = homeScanStep,
                    homeScanStatus = homeScanStatus,
                    homeScanProgress = scanProgress,
                    homeReport = homeReport,
                    onClearCache = {
                        val freed = scanner.clearSafeCache()
                        homeReport = scanner.collectDeviceHealth(
                            homeReport?.appsAudited ?: 0,
                            homeReport?.riskyAppsCount ?: 0,
                            homeReport?.durationMs ?: 0L
                        )
                        store.logEvent("Cleared temp cache", "Freed ${formatBytes(freed)} safely", "clean")
                        refreshTick++
                    },
                    onDismissHomePanel = { homePanelVisible = false },
                    onPickFile = { filePicker.launch(arrayOf("*/*")) },
                    onToggleVpn = ::toggleVpn,
                    onOpenSettings = { activeIndex = 3 },
                    onOpenScam = { scanSubTab = 1; activeIndex = 1 }
                )
                1 -> Column(modifier = Modifier.fillMaxSize()) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = LfBrand.ScreenPad, vertical = 4.dp)
                            .clip(CircleShape)
                            .background(cs.surfaceContainer)
                            .padding(4.dp),
                        horizontalArrangement = Arrangement.spacedBy(4.dp)
                    ) {
                        listOf(0 to "Apps & Files", 1 to "Scam & Links").forEach { (id, label) ->
                            val sel = scanSubTab == id
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(CircleShape)
                                    .background(if (sel) cs.primary else Color.Transparent)
                                    .clickable { scanSubTab = id }
                                    .padding(vertical = 8.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    text = label,
                                    color = if (sel) cs.onPrimary else cs.onSurfaceVariant,
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }
                        }
                    }
                    AnimatedContent(
                        targetState = scanSubTab,
                        transitionSpec = { fadeIn(tween(180)) togetherWith fadeOut(tween(140)) },
                        label = "scanSubSlide",
                        modifier = Modifier.weight(1f).fillMaxWidth()
                    ) { sub ->
                        if (sub == 0) {
                            ScanScreen(
                                isScanning = isScanning,
                                progress = scanProgress,
                                scanLabel = scanLabel,
                                includeSystemApps = includeSystemApps,
                                onToggleSystemApps = { includeSystemApps = it },
                                results = scanResults,
                                fileResult = fileResult,
                                allFilesReport = allFilesReport,
                                onStartScan = ::startAppScan,
                                onStartAllFilesScan = ::startAllFilesScan,
                                allFilesGranted = perms.allFilesGranted,
                                onPickFile = { filePicker.launch(arrayOf("*/*")) },
                                onAllowlist = { pkg ->
                                    store.addAllowlist(pkg)
                                    store.logEvent("Trusted $pkg", "Added to allowlist", "clean")
                                    scanResults = scanResults.map { if (it.target == pkg) it.copy(level = "clean", score = 0f, signals = emptyList()) else it }
                                    refreshTick++
                                },
                                onOpenAppInfo = { pkg ->
                                    runCatching {
                                        context.startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply { data = Uri.parse("package:$pkg") })
                                    }
                                },
                                onPromptUninstall = { pkg ->
                                    runCatching {
                                        context.startActivity(Intent(Intent.ACTION_DELETE).apply { data = Uri.parse("package:$pkg") })
                                    }
                                },
                                onQuarantineFile = { v, bytes ->
                                    if (bytes != null) {
                                        store.quarantineBytesCopy(v.displayLabel, bytes, v.sha256 ?: "unknown", v.summary, v.score)
                                        refreshTick++
                                    }
                                }
                            )
                        } else {
                            ScamScreen(
                                adBlockEnabled = adBlockEnabled,
                                sponsorBlockEnabled = sponsorBlockEnabled,
                                onLogEvent = { t, s, l -> store.logEvent(t, s, l); refreshTick++ }
                            )
                        }
                    }
                }
                2 -> PasswordVaultScreen(
                    onLogEvent = { t, s, l -> store.logEvent(t, s, l); refreshTick++ },
                    onSecureFlagChanged = { blocked ->
                        val w = (context as? android.app.Activity)?.window
                        if (blocked) w?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
                        else w?.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
                    }
                )
                3 -> SettingsScreen(
                    themeMode = themeMode,
                    onChangeTheme = onChangeTheme,
                    customPrimary = customPrimary,
                    customSecondary = customSecondary,
                    customAccent = customAccent,
                    onChangeCustomPrimary = onChangeCustomPrimary,
                    onChangeCustomSecondary = onChangeCustomSecondary,
                    onChangeCustomAccent = onChangeCustomAccent,
                    gradientEnabled = gradientEnabled,
                    onChangeGradientEnabled = onChangeGradientEnabled,
                    gradientStops = gradientStops,
                    gradientAngle = gradientAngle,
                    onChangeGradientStops = onChangeGradientStops,
                    onChangeGradientAngle = onChangeGradientAngle,
                    realtimeEnabled = realtimeEnabled,
                    onToggleRealtime = {
                        realtimeEnabled = it
                        store.setRealtimeProtectionEnabled(it)
                        refreshTick++
                    },
                    vpnActive = vpnActive,
                    onToggleVpn = ::toggleVpn,
                    adBlockEnabled = adBlockEnabled,
                    onToggleAdBlock = {
                        adBlockEnabled = it
                        store.setAdBlockerEnabled(it)
                        refreshTick++
                    },
                    sponsorBlockEnabled = sponsorBlockEnabled,
                    onToggleSponsorBlock = {
                        sponsorBlockEnabled = it
                        store.setSponsorBlockerEnabled(it)
                        refreshTick++
                    },
                    dnsRotatorEnabled = dnsRotatorEnabled,
                    onToggleDnsRotator = {
                        dnsRotatorEnabled = it
                        store.setDnsRotatorEnabled(it)
                        refreshTick++
                    },
                    customDns = customDns,
                    onCustomDnsChange = {
                        customDns = it
                        store.setCustomDns(it)
                    },
                    privacyEnhancerEnabled = privacyEnhancerEnabled,
                    onTogglePrivacyEnhancer = {
                        privacyEnhancerEnabled = it
                        store.setPrivacyEnhancerEnabled(it)
                        refreshTick++
                    },
                    ipProxyEndpoint = ipProxyEndpoint,
                    onIpProxyChange = {
                        ipProxyEndpoint = it
                        store.setIpProxyEndpoint(it)
                    },
                    nsfwEnabled = nsfwEnabled,
                    onToggleNsfw = { nsfwEnabled = it; store.setNsfwBlockEnabled(it); refreshTick++ },
                    pingOptEnabled = pingOptEnabled,
                    onTogglePingOpt = { pingOptEnabled = it; store.setPingOptimizerEnabled(it); refreshTick++ },
                    isBenchmarkingDns = isBenchmarkingDns,
                    pingResults = pingResults,
                    liveFeedDomains = liveFeedDomains,
                    isUpdatingFeeds = isUpdatingFeeds,
                    feedStatusText = feedStatusText,
                    autoFeedUpdateEnabled = autoFeedUpdateEnabled,
                    onToggleAutoFeedUpdate = { enabled ->
                        autoFeedUpdateEnabled = enabled
                        store.setAutoFeedUpdateEnabled(enabled)
                        com.lazyflow.security.data.FeedUpdateJobService.schedule(context, enabled)
                        refreshTick++
                    },
                    dnsBypassPackages = dnsBypassPackages,
                    onToggleDnsBypassPackage = { pkg ->
                        store.toggleDnsBypassPackage(pkg)
                        dnsBypassPackages = store.getDnsBypassPackages()
                        refreshTick++
                    },
                    onUpdateFeeds = {
                        if (!isUpdatingFeeds) {
                            isUpdatingFeeds = true
                            feedStatusText = "Downloading open-source rules..."
                            scope.launch {
                                val res = FeedUpdater.updateAllFeeds(context)
                                liveFeedDomains = res.totalDomains
                                feedStatusText = res.summary
                                isUpdatingFeeds = false
                                refreshTick++
                            }
                        }
                    },
                    onOpenBatteryOpt = {
                        runCatching {
                            context.startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                                data = Uri.parse("package:${context.packageName}")
                            })
                        }
                    },
                    isBatteryUnrestricted = PermissionHelper.isBatteryUnrestricted(context),
                    isCheckingUpdate = isCheckingUpdate,
                    updateStatusText = updateStatusText,
                    onCheckUpdates = {
                        if (!isCheckingUpdate) {
                            isCheckingUpdate = true
                            updateStatusText = "Checking GitHub releases..."
                            scope.launch {
                                val res = AppUpdater.fetchLatestRelease(BuildConfig.VERSION_NAME, onlyIfNewer = true)
                                res.onSuccess { rel ->
                                    if (rel != null) {
                                        pendingRelease = rel
                                        pendingReleaseIsNewer = true
                                        updateDownloadState = UpdateDownloadState()
                                        updateStatusText = "Update available: ${rel.tagName}"
                                    } else {
                                        updateStatusText = "You are on the latest version (v${BuildConfig.VERSION_NAME})."
                                    }
                                }.onFailure { err ->
                                    updateStatusText = err.message ?: "Update check failed."
                                }
                                isCheckingUpdate = false
                            }
                        }
                    },
                    onViewChangelog = {
                        if (!isCheckingUpdate) {
                            isCheckingUpdate = true
                            updateStatusText = "Loading changelog..."
                            scope.launch {
                                val res = AppUpdater.fetchLatestRelease(BuildConfig.VERSION_NAME, onlyIfNewer = false)
                                res.onSuccess { rel ->
                                    if (rel != null) {
                                        pendingRelease = rel
                                        pendingReleaseIsNewer = AppUpdater.isNewerVersion(rel.versionName, BuildConfig.VERSION_NAME)
                                        updateDownloadState = UpdateDownloadState()
                                        updateStatusText = "Showing ${rel.tagName} release notes"
                                    } else {
                                        updateStatusText = "No published release notes yet."
                                    }
                                }.onFailure { err ->
                                    updateStatusText = err.message ?: "Could not load changelog."
                                }
                                isCheckingUpdate = false
                            }
                        }
                    },
                    onRunDnsBenchmark = {
                        if (!isBenchmarkingDns) {
                            isBenchmarkingDns = true
                            scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                                val res = LocalDnsShieldService.benchmarkResolvers()
                                val best = res.firstOrNull { it.third < 9000L }
                                if (best != null) {
                                    store.setFastestDns(best.first)
                                    LocalDnsShieldService.currentUpstream = best.first
                                    LocalDnsShieldService.lastLatencyMs = best.third
                                    store.logEvent("DNS optimized", "Fastest: ${best.second} (${best.first}) · ${best.third} ms", "clean")
                                }
                                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                    pingResults = res
                                    isBenchmarkingDns = false
                                    refreshTick++
                                }
                            }
                        }
                    },
                    autoRejectCookies = autoRejectCookies,
                    onToggleAutoRejectCookies = { autoRejectCookies = it; store.setAutoRejectCookiesEnabled(it); refreshTick++ },
                    browserShieldEnabled = browserShieldEnabled,
                    onToggleBrowserShield = { browserShieldEnabled = it; store.setBrowserShieldEnabled(it); refreshTick++ },
                    overlayGuardEnabled = overlayGuardEnabled,
                    onToggleOverlayGuard = { overlayGuardEnabled = it; store.setScreenOverlayGuardEnabled(it); refreshTick++ },
                    fakeFpProfile = fakeFpProfile,
                    onRegenerateFp = {
                        fakeFpProfile = store.regenerateFakeFingerprint()
                        store.logEvent("Identity rotated", "Generated new synthetic browser profile", "info")
                        refreshTick++
                    },
                    batteryTemp = batteryTemp,
                    minerVerdict = minerVerdict,
                    dnsBlocks = dnsBlocks,
                    quarantine = quarantine,
                    allowlist = allowlist,
                    engineInfo = engineInfo,
                    onOpenAccessibilitySettings = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                    },
                    onOpenNotificationSettings = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)) }
                    },
                    onOpenPrivacySettings = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_PRIVACY_SETTINGS)) }
                    },
                    onOpenVpnSettings = {
                        runCatching { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
                    },
                    perms = perms,
                    onRequestNotifications = onRequestNotifications,
                    onOpenAllFilesAccess = onOpenAllFilesAccess,
                    onDeleteQuarantine = { id -> store.deleteQuarantineEntry(id); refreshTick++ },
                    onRemoveAllowlist = { item -> store.removeAllowlist(item); refreshTick++ },
                    onRefresh = { refreshTick++ }
                )
            }
        }
    }
}

@Composable
private fun HomeScreen(
    isScanning: Boolean,
    vpnActive: Boolean,
    realtimeEnabled: Boolean,
    adBlockEnabled: Boolean,
    sponsorBlockEnabled: Boolean,
    lastSummary: ScanSummary,
    engineInfo: EngineInfo,
    events: List<ScanEvent>,
    riskyCount: Int,
    onStartScan: () -> Unit,
    homePanelVisible: Boolean,
    homeScanStep: Int,
    homeScanStatus: String,
    homeScanProgress: Float,
    homeReport: DeviceHealthReport?,
    onClearCache: () -> Unit,
    onDismissHomePanel: () -> Unit,
    onPickFile: () -> Unit,
    onToggleVpn: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenScam: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val accent by animateColorAsState(
        when {
            isScanning -> LfBrand.Blue
            riskyCount > 0 -> LfBrand.Caution
            else -> cs.primary
        },
        tween(400),
        label = "accent"
    )
    val headline = when {
        isScanning -> "Scanning device"
        riskyCount > 0 -> "$riskyCount item(s) to review"
        else -> "You're protected"
    }
    val subline = when {
        isScanning -> "Auditing apps locally in Rust..."
        riskyCount > 0 -> "Review findings. Nothing is removed automatically."
        lastSummary.appsScanned > 0 -> "Last checked ${lastSummary.appsScanned} apps · no threats found."
        else -> "Real-time & offline Rust defense. Legitimate apps stay untouched."
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = LfBrand.ScreenPad, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            StaggerItem(0) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusHero))
                        .background(Brush.verticalGradient(listOf(cs.primaryContainer.copy(alpha = 0.65f), cs.surface)))
                        .padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    HeroHalo(accent = accent, isScanning = isScanning, size = 104.dp)
                    Spacer(Modifier.height(10.dp))
                    Text(headline, style = MaterialTheme.typography.headlineLarge, color = cs.onSurface)
                    Spacer(Modifier.height(4.dp))
                    Text(subline, style = MaterialTheme.typography.bodyMedium, color = cs.onSurfaceVariant)
                    Spacer(Modifier.height(18.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SpringPillButton(
                            text = if (isScanning) "Scanning..." else "Scan now",
                            onClick = onStartScan,
                            enabled = !isScanning,
                            icon = Icons.Rounded.Radar,
                            modifier = Modifier.weight(1f)
                        )
                        SpringTonalButton(text = "File", onClick = onPickFile, icon = Icons.Rounded.FolderOpen)
                    }
                }
            }
        }

        item {
            HomeScanPanel(
                visible = homePanelVisible,
                isRunning = isScanning,
                stepIndex = homeScanStep,
                statusText = homeScanStatus,
                progress = homeScanProgress,
                report = homeReport,
                onClearCache = onClearCache,
                onDismiss = onDismissHomePanel
            )
        }

        item {
            StaggerItem(1) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    StatCard(if (lastSummary.appsScanned > 0) "${lastSummary.appsScanned}" else "—", "Apps audited", Modifier.weight(1f))
                    StatCard("${engineInfo.hashSignatures + engineInfo.bytePatterns}", "Signatures", Modifier.weight(1f))
                    StatCard("${engineInfo.adSponsorDomains}", "Ad/Sponsor", Modifier.weight(1f))
                }
            }
        }

        item {
            StaggerItem(2) {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    HomeModuleRow(
                        Icons.Rounded.Shield,
                        "Real-time protection",
                        if (realtimeEnabled) "Active · Accessibility & Messages ready" else "Paused — tap to configure",
                        realtimeEnabled,
                        onOpenSettings
                    )
                    HomeModuleRow(
                        Icons.Rounded.Block,
                        "Ad & sponsor blocker",
                        if (vpnActive && (adBlockEnabled || sponsorBlockEnabled)) "Blocking via local DNS Shield" else "Enable DNS Shield to filter ads",
                        vpnActive && (adBlockEnabled || sponsorBlockEnabled),
                        onToggleVpn
                    )
                    HomeModuleRow(
                        Icons.Rounded.Link,
                        "Anti-scam & phishing",
                        "Offline URL, Punycode & SMS checks",
                        true,
                        onOpenScam
                    )
                }
            }
        }

        if (events.isNotEmpty()) {
            item {
                Text("Threat & activity log (tap for details)", style = MaterialTheme.typography.titleMedium, color = cs.onSurfaceVariant, modifier = Modifier.padding(start = 4.dp, top = 4.dp))
            }
            items(events.take(15), key = { it.id }) { ev ->
                var expanded by remember(ev.id) { mutableStateOf(false) }
                val chev by animateFloatAsState(if (expanded) 180f else 0f, spring(stiffness = Spring.StiffnessMedium), label = "evchev")
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusInner))
                        .background(cs.surface)
                        .clickable { expanded = !expanded }
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(ev.title, color = cs.onSurface, fontSize = 14.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                            Text(ev.subtitle, color = cs.onSurfaceVariant, fontSize = 12.sp, maxLines = if (expanded) 6 else 1, overflow = TextOverflow.Ellipsis)
                        }
                        Spacer(Modifier.width(8.dp))
                        VerdictChip(ev.level)
                        Icon(Icons.Rounded.ExpandMore, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(18.dp).rotate(chev))
                    }
                    AnimatedVisibility(visible = expanded) {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text(
                                "Logged at ${formatTime(ev.timestampMs)} · Action taken safely on-device (no data uploaded).",
                                color = cs.onSurfaceVariant,
                                fontSize = 11.sp
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HomeModuleRow(icon: androidx.compose.ui.graphics.vector.ImageVector, title: String, subtitle: String, active: Boolean, onClick: () -> Unit) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(LfBrand.RadiusCard))
            .background(cs.surface)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(if (active) cs.primaryContainer else cs.surfaceContainerHigh),
            contentAlignment = Alignment.Center
        ) {
            Icon(icon, contentDescription = null, tint = if (active) cs.primary else cs.onSurfaceVariant, modifier = Modifier.size(20.dp))
        }
        Spacer(Modifier.width(14.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = cs.onSurface, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
            Text(subtitle, color = cs.onSurfaceVariant, fontSize = 12.sp)
        }
        Text(
            text = if (active) "On" else "Off",
            color = if (active) cs.primary else cs.onSurfaceVariant,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold
        )
    }
}

@Composable
private fun StatCard(value: String, label: String, modifier: Modifier = Modifier) {
    val cs = MaterialTheme.colorScheme
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(LfBrand.RadiusCard))
            .background(cs.surface)
            .padding(vertical = 14.dp, horizontal = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Text(value, style = TextStyle(color = cs.onSurface, fontSize = 20.sp, fontWeight = FontWeight.SemiBold, fontFeatureSettings = "tnum"))
        Spacer(Modifier.height(2.dp))
        Text(label, color = cs.onSurfaceVariant, fontSize = 11.sp, maxLines = 1)
    }
}

@Composable
private fun ScanScreen(
    isScanning: Boolean,
    progress: Float,
    scanLabel: String,
    includeSystemApps: Boolean,
    onToggleSystemApps: (Boolean) -> Unit,
    results: List<ScanVerdict>,
    fileResult: Pair<ScanVerdict, ByteArray?>?,
    allFilesReport: AllFilesScanReport?,
    onStartScan: () -> Unit,
    onStartAllFilesScan: () -> Unit,
    allFilesGranted: Boolean,
    onPickFile: () -> Unit,
    onAllowlist: (String) -> Unit,
    onOpenAppInfo: (String) -> Unit,
    onPromptUninstall: (String) -> Unit,
    onQuarantineFile: (ScanVerdict, ByteArray?) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val smoothProgress by animateFloatAsState(progress.coerceIn(0f, 1f), tween(220), label = "scanProg")

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = LfBrand.ScreenPad, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            StaggerItem(0) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusHero))
                        .background(cs.surface)
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text("Security scan", style = MaterialTheme.typography.titleLarge, color = cs.onSurface)
                    Text("Audits installed apps and any APK or file offline. Legitimate and system apps are never harmed.", color = cs.onSurfaceVariant, fontSize = 13.sp)
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        SpringPillButton("Scan apps", onStartScan, Modifier.weight(1f), enabled = !isScanning, icon = Icons.Rounded.Radar)
                        SpringTonalButton("File / APK", onPickFile, enabled = !isScanning, icon = Icons.Rounded.FolderOpen)
                    }
                    SpringTonalButton(
                        text = if (allFilesGranted) "Scan all files (deep storage)" else "Enable all files scan",
                        onClick = onStartAllFilesScan,
                        enabled = !isScanning,
                        modifier = Modifier.fillMaxWidth(),
                        icon = Icons.Rounded.FolderOpen
                    )
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(LfBrand.RadiusInner))
                            .background(cs.surfaceContainer)
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Include system apps", color = cs.onSurface, fontSize = 13.sp, modifier = Modifier.weight(1f))
                        VisibleSwitch(checked = includeSystemApps, onCheckedChange = onToggleSystemApps)
                    }
                }
            }
        }

        item {
            AnimatedVisibility(visible = isScanning, enter = fadeIn() + expandVertically(), exit = fadeOut()) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.primaryContainer)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    LinearProgressIndicator(
                        progress = { smoothProgress },
                        modifier = Modifier.fillMaxWidth().height(6.dp),
                        color = cs.primary,
                        trackColor = cs.surfaceContainerHigh,
                        strokeCap = StrokeCap.Round
                    )
                    Text(scanLabel, color = cs.onPrimaryContainer, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }

        if (allFilesReport != null) {
            item {
                var expandReport by remember(allFilesReport.timestampMs) { mutableStateOf(allFilesReport.findings.isNotEmpty()) }
                val chev by animateFloatAsState(if (expandReport) 180f else 0f, spring(stiffness = Spring.StiffnessMedium), label = "afchev")
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(if (allFilesReport.findings.isEmpty()) cs.primaryContainer else cs.surface)
                        .clickable { expandReport = !expandReport }
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = if (allFilesReport.findings.isEmpty()) "All-files scan complete — clean" else "All-files scan found ${allFilesReport.findings.size} item(s)",
                                color = cs.onSurface,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "${allFilesReport.filesScanned} files · ${formatBytes(allFilesReport.bytesScanned)} · ${allFilesReport.durationMs} ms",
                                color = cs.onSurfaceVariant,
                                fontSize = 12.sp
                            )
                        }
                        VerdictChip(if (allFilesReport.findings.isEmpty()) "clean" else "caution")
                        Icon(Icons.Rounded.ExpandMore, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(20.dp).rotate(chev))
                    }
                    AnimatedVisibility(visible = expandReport) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = if (allFilesReport.findings.isEmpty())
                                    "Every inspected file passed SHA-256 hash, byte-pattern, disguise-extension, and Shannon entropy checks. Read-only scan — no files were modified."
                                else
                                    "Review the flagged items below. Use Allowlist for trusted tools or Isolate copy for suspicious files.",
                                color = cs.onSurfaceVariant,
                                fontSize = 12.sp
                            )
                        }
                    }
                }
            }
        }

        if (fileResult != null) {
            val (fv, fBytes) = fileResult
            item { VerdictCard(fv, true, { onAllowlist(fv.displayLabel) }, {}, {}, { onQuarantineFile(fv, fBytes) }) }
        }

        if (results.isNotEmpty()) {
            val flagged = results.filter { it.isRisky || it.level == "info" }
            item {
                Text(
                    if (flagged.isEmpty()) "All ${results.size} apps look clean" else "${flagged.size} findings of ${results.size} apps",
                    color = if (flagged.isEmpty()) cs.secondary else cs.onSurfaceVariant,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(start = 4.dp)
                )
            }
            items(flagged.ifEmpty { results.take(8) }, key = { it.target }) { v ->
                VerdictCard(v, false, { onAllowlist(v.target) }, { onOpenAppInfo(v.target) }, { onPromptUninstall(v.target) }, {})
            }
        }
    }
}

@Composable
private fun VerdictCard(
    verdict: ScanVerdict,
    isFile: Boolean,
    onAllowlist: () -> Unit,
    onOpenAppInfo: () -> Unit,
    onPromptUninstall: () -> Unit,
    onQuarantine: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    var expanded by remember { mutableStateOf(verdict.isRisky) }
    val chev by animateFloatAsState(if (expanded) 180f else 0f, spring(stiffness = Spring.StiffnessMedium), label = "chev")

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
            .clip(RoundedCornerShape(LfBrand.RadiusCard))
            .background(cs.surface)
            .clickable { expanded = !expanded }
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(modifier = Modifier.weight(1f)) {
                Text(verdict.displayLabel, color = cs.onSurface, fontSize = 15.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(verdict.target, color = cs.onSurfaceVariant, fontSize = 11.sp, fontFamily = FontFamily.Monospace, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(8.dp))
            VerdictChip(verdict.level)
            Icon(Icons.Rounded.ExpandMore, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(20.dp).rotate(chev))
        }
        AnimatedVisibility(visible = expanded) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(verdict.summary, color = cs.onSurfaceVariant, fontSize = 12.sp)
                verdict.signals.forEach { SignalPill(it) }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = onAllowlist) { Text("Allowlist", color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold) }
                    if (isFile && verdict.isRisky) {
                        TextButton(onClick = onQuarantine) { Text("Isolate copy", color = LfBrand.Caution, fontSize = 12.sp, fontWeight = FontWeight.SemiBold) }
                    } else if (!isFile) {
                        TextButton(onClick = onOpenAppInfo) { Text("App info", color = cs.onSurfaceVariant, fontSize = 12.sp) }
                        if (verdict.isRisky && !verdict.trust.isSystemApp) {
                            TextButton(onClick = onPromptUninstall) { Text("Uninstall", color = LfBrand.Danger, fontSize = 12.sp, fontWeight = FontWeight.SemiBold) }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ScamScreen(
    adBlockEnabled: Boolean,
    sponsorBlockEnabled: Boolean,
    onLogEvent: (String, String, String) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    var input by remember { mutableStateOf("") }
    var result by remember { mutableStateOf<ScanVerdict?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = LfBrand.ScreenPad, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            StaggerItem(0) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusHero))
                        .background(cs.surface)
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text("Scam & phishing guard", style = MaterialTheme.typography.titleLarge, color = cs.onSurface)
                    Text("Checks URLs, Punycode lookalikes, SMS lures, and ad/sponsor domains offline inside Rust.", color = cs.onSurfaceVariant, fontSize = 13.sp)
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        placeholder = { Text("https://... or pasted SMS", color = cs.onSurfaceVariant) },
                        modifier = Modifier.fillMaxWidth(),
                        minLines = 3,
                        maxLines = 6,
                        shape = RoundedCornerShape(LfBrand.RadiusInner),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = cs.primary,
                            unfocusedBorderColor = cs.outline,
                            focusedContainerColor = cs.surfaceContainer,
                            unfocusedContainerColor = cs.surfaceContainer,
                            focusedTextColor = cs.onSurface,
                            unfocusedTextColor = cs.onSurface
                        )
                    )
                    val scamCtx = LocalContext.current
                    val scamScope = rememberCoroutineScope()
                    val scamStore = remember { SecurityStore(scamCtx) }
                    var vtUrlStatus by remember { mutableStateOf("") }
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        SpringPillButton(
                            text = "Check URL",
                            onClick = {
                                val t = input.trim()
                                if (t.isNotEmpty()) {
                                    val v = NativeEngine.checkUrl(t)
                                    result = v
                                    onLogEvent("Checked URL", "${v.level} · score ${v.score.toInt()}", v.level)
                                    val vtKey = scamStore.getVirusTotalApiKey()
                                    if (vtKey.isNotBlank()) {
                                        vtUrlStatus = "Cross-checking with VirusTotal..."
                                        scamScope.launch {
                                            val vt = com.lazyflow.security.threat.VirusTotalClient.checkUrl(vtKey, t)
                                            vtUrlStatus = vt.summary
                                        }
                                    } else {
                                        vtUrlStatus = ""
                                    }
                                }
                            },
                            modifier = Modifier.weight(1f)
                        )
                        SpringTonalButton(
                            text = "Check text",
                            onClick = {
                                val t = input.trim()
                                if (t.isNotEmpty()) {
                                    val v = NativeEngine.checkText(t)
                                    result = v
                                    vtUrlStatus = ""
                                    onLogEvent("Checked text", "${v.level} · score ${v.score.toInt()}", v.level)
                                }
                            }
                        )
                    }
                    if (vtUrlStatus.isNotBlank()) {
                        Text(vtUrlStatus, color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }

        item {
            StaggerItem(1) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Icon(Icons.Rounded.Block, contentDescription = null, tint = cs.primary)
                    Spacer(Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Ad & sponsor shield", color = cs.onSurface, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            "Ads: ${if (adBlockEnabled) "On" else "Off"} · Sponsors: ${if (sponsorBlockEnabled) "On" else "Off"} (manage in Settings)",
                            color = cs.onSurfaceVariant,
                            fontSize = 12.sp
                        )
                    }
                }
            }
        }

        item {
            AnimatedVisibility(visible = result != null, enter = fadeIn() + expandVertically()) {
                val v = result ?: return@AnimatedVisibility
                val barProg by animateFloatAsState((v.score / 100f).coerceIn(0.04f, 1f), tween(520), label = "rbar")
                val barColor by animateColorAsState(
                    when (v.level) {
                        "high_risk" -> LfBrand.Danger
                        "caution" -> LfBrand.Caution
                        else -> cs.secondary
                    },
                    tween(300),
                    label = "rcol"
                )
                var showDetails by remember(v.target, v.score) { mutableStateOf(v.isRisky) }
                val chev by animateFloatAsState(if (showDetails) 180f else 0f, spring(stiffness = Spring.StiffnessMedium), label = "scamChev")
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .clickable { showDetails = !showDetails }
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = v.threatType,
                                color = cs.onSurface,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "Score ${v.score.toInt()}/100 · ${v.layersChecked} layer(s) verified",
                                style = TextStyle(color = cs.onSurfaceVariant, fontSize = 12.sp, fontFeatureSettings = "tnum")
                            )
                        }
                        VerdictChip(v.level)
                        Icon(Icons.Rounded.ExpandMore, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(22.dp).rotate(chev))
                    }
                    LinearProgressIndicator(progress = { barProg }, modifier = Modifier.fillMaxWidth().height(8.dp), color = barColor, trackColor = cs.surfaceContainerHigh, strokeCap = StrokeCap.Round)
                    Text(v.summary, color = cs.onSurfaceVariant, fontSize = 12.sp)
                    AnimatedVisibility(visible = showDetails, enter = fadeIn() + expandVertically()) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            if (v.signals.isEmpty()) {
                                Text(
                                    "Checked against blocklist, Punycode/IDN homograph, Levenshtein typosquatting, open-redirect, dangerous scheme, query harvesting, and DGA entropy layers.",
                                    color = cs.onSurfaceVariant,
                                    fontSize = 12.sp
                                )
                            } else {
                                v.signals.forEach { SignalPill(it) }
                            }
                            Text(
                                "Latency: ${v.latencyUs} us · Multi-layer offline Rust analysis",
                                color = cs.onSurfaceVariant,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    themeMode: String,
    onChangeTheme: (String) -> Unit,
    customPrimary: Long,
    customSecondary: Long,
    customAccent: Long,
    onChangeCustomPrimary: (Long) -> Unit,
    onChangeCustomSecondary: (Long) -> Unit,
    onChangeCustomAccent: (Long) -> Unit,
    gradientEnabled: Boolean,
    onChangeGradientEnabled: (Boolean) -> Unit,
    gradientStops: List<Long>,
    gradientAngle: Float,
    onChangeGradientStops: (List<Long>) -> Unit,
    onChangeGradientAngle: (Float) -> Unit,
    realtimeEnabled: Boolean,
    onToggleRealtime: (Boolean) -> Unit,
    vpnActive: Boolean,
    onToggleVpn: () -> Unit,
    adBlockEnabled: Boolean,
    onToggleAdBlock: (Boolean) -> Unit,
    sponsorBlockEnabled: Boolean,
    onToggleSponsorBlock: (Boolean) -> Unit,
    dnsRotatorEnabled: Boolean,
    onToggleDnsRotator: (Boolean) -> Unit,
    customDns: String,
    onCustomDnsChange: (String) -> Unit,
    privacyEnhancerEnabled: Boolean,
    onTogglePrivacyEnhancer: (Boolean) -> Unit,
    ipProxyEndpoint: String,
    onIpProxyChange: (String) -> Unit,
    nsfwEnabled: Boolean,
    onToggleNsfw: (Boolean) -> Unit,
    pingOptEnabled: Boolean,
    onTogglePingOpt: (Boolean) -> Unit,
    isBenchmarkingDns: Boolean,
    pingResults: List<Triple<String, String, Long>>,
    liveFeedDomains: Int,
    isUpdatingFeeds: Boolean,
    feedStatusText: String,
    autoFeedUpdateEnabled: Boolean,
    onToggleAutoFeedUpdate: (Boolean) -> Unit,
    dnsBypassPackages: Set<String>,
    onToggleDnsBypassPackage: (String) -> Unit,
    onUpdateFeeds: () -> Unit,
    onOpenBatteryOpt: () -> Unit,
    isBatteryUnrestricted: Boolean,
    isCheckingUpdate: Boolean,
    updateStatusText: String,
    onCheckUpdates: () -> Unit,
    onViewChangelog: () -> Unit,
    onRunDnsBenchmark: () -> Unit,
    autoRejectCookies: Boolean,
    onToggleAutoRejectCookies: (Boolean) -> Unit,
    browserShieldEnabled: Boolean,
    onToggleBrowserShield: (Boolean) -> Unit,
    overlayGuardEnabled: Boolean,
    onToggleOverlayGuard: (Boolean) -> Unit,
    fakeFpProfile: String,
    onRegenerateFp: () -> Unit,
    batteryTemp: Float,
    minerVerdict: ScanVerdict,
    dnsBlocks: List<DnsBlockEntry>,
    quarantine: List<QuarantineEntry>,
    allowlist: Set<String>,
    engineInfo: EngineInfo,
    onOpenAccessibilitySettings: () -> Unit,
    onOpenNotificationSettings: () -> Unit,
    onOpenPrivacySettings: () -> Unit,
    onOpenVpnSettings: () -> Unit,
    perms: PermissionStates,
    onRequestNotifications: () -> Unit,
    onOpenAllFilesAccess: () -> Unit,
    onDeleteQuarantine: (String) -> Unit,
    onRemoveAllowlist: (String) -> Unit,
    onRefresh: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val topCtx = LocalContext.current
    val topStore = remember { SecurityStore(topCtx) }
    var vaultOpen by remember { mutableStateOf(false) }
    var appreciationPopupEnabled by remember { mutableStateOf(topStore.isAppreciationPopupEnabled()) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = LfBrand.ScreenPad, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Material 3 Expressive: About the developer / Star the repo card (1:1 FluentFlow match)
        item {
            val shift = androidx.compose.animation.core.rememberInfiniteTransition(label = "starCardShift")
            val cobaltA by shift.animateColor(
                initialValue = Color(0xFF1B6EF3),
                targetValue = Color(0xFF1D4ED8),
                animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                    animation = androidx.compose.animation.core.tween(3600, easing = androidx.compose.animation.core.FastOutSlowInEasing),
                    repeatMode = androidx.compose.animation.core.RepeatMode.Reverse
                ),
                label = "cobaltA"
            )
            val cobaltB by shift.animateColor(
                initialValue = Color(0xFF1E40AF),
                targetValue = Color(0xFF2563EB),
                animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                    animation = androidx.compose.animation.core.tween(3600, easing = androidx.compose.animation.core.FastOutSlowInEasing),
                    repeatMode = androidx.compose.animation.core.RepeatMode.Reverse
                ),
                label = "cobaltB"
            )
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(28.dp))
                    .background(androidx.compose.ui.graphics.Brush.linearGradient(listOf(cobaltA, cobaltB)))
                    .clickable {
                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse("https://github.com/ItzPhantomm/LazyFlow"))
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        runCatching { topCtx.startActivity(intent) }
                    }
                    .padding(horizontal = 20.dp, vertical = 18.dp)
            ) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "About the developer · Complexity",
                            style = MaterialTheme.typography.labelMedium,
                            color = Color.White.copy(alpha = 0.85f)
                        )
                        Icon(
                            Icons.AutoMirrored.Rounded.OpenInNew,
                            contentDescription = "Open GitHub",
                            tint = Color.White.copy(alpha = 0.9f),
                            modifier = Modifier.size(18.dp)
                        )
                    }
                    Text(
                        text = "LazyFlow by ItzPhantomm",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold,
                        color = Color.White
                    )
                    Text(
                        text = "Free, open source, and built for fast, private Android security.",
                        style = MaterialTheme.typography.bodySmall,
                        color = Color.White.copy(alpha = 0.88f)
                    )
                    Spacer(Modifier.height(2.dp))
                    androidx.compose.material3.Surface(
                        shape = RoundedCornerShape(99.dp),
                        color = Color.White.copy(alpha = 0.18f)
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Icon(
                                Icons.Rounded.Star,
                                contentDescription = null,
                                tint = Color(0xFFFDE047),
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = "Star the repo",
                                style = MaterialTheme.typography.labelLarge,
                                fontWeight = FontWeight.SemiBold,
                                color = Color.White
                            )
                        }
                    }
                }
            }
        }

        // Material 3 Expressive: Share LazyFlow + Other apps (FluentFlow) (1:1 FluentFlow teal style)
        item {
            val shareShift = androidx.compose.animation.core.rememberInfiniteTransition(label = "shareBtnShift")
            val tealA by shareShift.animateColor(
                initialValue = Color(0xFF0F766E),
                targetValue = Color(0xFF0E7490),
                animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                    animation = androidx.compose.animation.core.tween(3900, easing = androidx.compose.animation.core.FastOutSlowInEasing),
                    repeatMode = androidx.compose.animation.core.RepeatMode.Reverse
                ),
                label = "tealA"
            )
            val tealB by shareShift.animateColor(
                initialValue = Color(0xFF115E59),
                targetValue = Color(0xFF0369A1),
                animationSpec = androidx.compose.animation.core.infiniteRepeatable(
                    animation = androidx.compose.animation.core.tween(3900, easing = androidx.compose.animation.core.FastOutSlowInEasing),
                    repeatMode = androidx.compose.animation.core.RepeatMode.Reverse
                ),
                label = "tealB"
            )
            val shareShape = RoundedCornerShape(
                topStart = 24.dp,
                topEnd = 10.dp,
                bottomStart = 10.dp,
                bottomEnd = 24.dp
            )
            val otherShape = RoundedCornerShape(
                topStart = 10.dp,
                topEnd = 24.dp,
                bottomStart = 24.dp,
                bottomEnd = 10.dp
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .clip(shareShape)
                        .background(androidx.compose.ui.graphics.Brush.horizontalGradient(listOf(tealA, tealB)))
                        .clickable {
                            val shareText = "Check out LazyFlow — free, open-source Android antivirus, anti-scam, DNS shield & password vault powered by Rust!\nhttps://github.com/ItzPhantomm/LazyFlow/releases/latest"
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "text/plain"
                                putExtra(Intent.EXTRA_TEXT, shareText)
                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            }
                            runCatching { topCtx.startActivity(Intent.createChooser(send, "Share LazyFlow")) }
                        }
                        .padding(horizontal = 16.dp, vertical = 14.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Icon(
                            Icons.Rounded.Share,
                            contentDescription = null,
                            tint = Color.White,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(Modifier.size(8.dp))
                        Text(
                            text = "Share LazyFlow!",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = Color.White,
                            maxLines = 1
                        )
                    }
                }
                Box(
                    modifier = Modifier
                        .clip(otherShape)
                        .background(androidx.compose.ui.graphics.Brush.horizontalGradient(listOf(tealB, tealA)))
                        .clickable {
                            val intent = Intent(
                                Intent.ACTION_VIEW,
                                Uri.parse("https://rookieenough.github.io/Orion-Data/app/?id=fluentflow")
                            ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            runCatching { topCtx.startActivity(intent) }
                        }
                        .padding(horizontal = 14.dp, vertical = 14.dp)
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Text(
                            text = "FluentFlow",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = Color.White,
                            maxLines = 1
                        )
                        Icon(
                            Icons.AutoMirrored.Rounded.OpenInNew,
                            contentDescription = "Check out FluentFlow on Orion Store",
                            tint = Color.White.copy(alpha = 0.9f),
                            modifier = Modifier.size(15.dp)
                        )
                    }
                }
            }
        }

        // Appearance (Auto / Dark / Light / Green / Custom Theme Maker)
        item {
            StaggerItem(0) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Icon(Icons.Rounded.Palette, contentDescription = null, tint = cs.primary, modifier = Modifier.size(20.dp))
                        Text("Theme & Maker", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    }
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("dynamic" to "Auto", "dark" to "Dark", "light" to "Light", "green" to "Green", "custom" to "Custom").forEach { (id, label) ->
                            val selected = themeMode == id
                            Box(
                                modifier = Modifier
                                    .weight(1f)
                                    .clip(CircleShape)
                                    .background(if (selected) cs.primary else cs.surfaceContainerHigh)
                                    .border(1.dp, if (selected) cs.primary else cs.outlineVariant, CircleShape)
                                    .clickable { onChangeTheme(id) }
                                    .padding(vertical = 9.dp),
                                contentAlignment = Alignment.Center
                            ) {
                                Text(
                                    label,
                                    color = if (selected) cs.onPrimary else cs.onSurface,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1
                                )
                            }
                        }
                    }
                    AnimatedVisibility(visible = themeMode == "custom") {
                        com.lazyflow.security.ui.components.ThemeMakerPanel(
                            primaryArgb = customPrimary,
                            secondaryArgb = customSecondary,
                            accentArgb = customAccent,
                            gradientEnabled = gradientEnabled,
                            onGradientEnabledChange = onChangeGradientEnabled,
                            gradientStops = gradientStops,
                            gradientAngle = gradientAngle,
                            onPrimaryChange = onChangeCustomPrimary,
                            onSecondaryChange = onChangeCustomSecondary,
                            onAccentChange = onChangeCustomAccent,
                            onGradientStopsChange = onChangeGradientStops,
                            onGradientAngleChange = onChangeGradientAngle
                        )
                    }
                    var micCamGuard by remember { mutableStateOf(topStore.isMicCamGuardEnabled()) }
                    var screenRecGuard by remember { mutableStateOf(topStore.isScreenRecordGuardEnabled()) }
                    var clipGuard by remember { mutableStateOf(topStore.isClipboardGuardEnabled()) }
                    var trackerScan by remember { mutableStateOf(topStore.isTrackerScanEnabled()) }
                    ToggleSettingRow(
                        "Microphone & Camera guard",
                        "Quiet alerts when mic/camera open while screen is off",
                        micCamGuard,
                        { micCamGuard = it; topStore.setMicCamGuardEnabled(it) }
                    )
                    ToggleSettingRow(
                        "Screen recording guard",
                        "Alerts when a virtual capture display is attached",
                        screenRecGuard,
                        { screenRecGuard = it; topStore.setScreenRecordGuardEnabled(it) }
                    )
                    ToggleSettingRow(
                        "Clipboard phishing guard",
                        "Checks copied URLs locally (never reads sensitive password clips)",
                        clipGuard,
                        { clipGuard = it; topStore.setClipboardGuardEnabled(it) }
                    )
                    ToggleSettingRow(
                        "Tracker SDK inspection",
                        "Offline DEX scan for 35+ analytics/ad SDKs (reported as Info)",
                        trackerScan,
                        { trackerScan = it; topStore.setTrackerScanEnabled(it) }
                    )
                    ToggleSettingRow(
                        "Appreciation popup on startup",
                        "Shows a minimal thank-you card after startup with Star & Share",
                        appreciationPopupEnabled,
                        {
                            appreciationPopupEnabled = it
                            topStore.setAppreciationPopupEnabled(it)
                        }
                    )
                }
            }
        }

        // Required Permissions — automatically cuts/removes items once enabled (live system check)!
        item {
            val pending = buildList {
                if (!perms.notificationsGranted) add(Triple(Icons.Rounded.NotificationsActive, "Threat notifications", onRequestNotifications))
                if (!perms.allFilesGranted) add(Triple(Icons.Rounded.FolderOpen, "All files access (deep scan)", onOpenAllFilesAccess))
                if (!perms.vpnActive) add(Triple(Icons.Rounded.Shield, "Local DNS Shield (VPN)", onToggleVpn))
                if (!perms.accessibilityConnected) add(Triple(Icons.Rounded.AccessibilityNew, "Accessibility Link Guard", onOpenAccessibilitySettings))
                if (!perms.notifListenerConnected) add(Triple(Icons.Rounded.NotificationsActive, "Notification Message Guard", onOpenNotificationSettings))
                if (!isBatteryUnrestricted) add(Triple(Icons.Rounded.Bolt, "Unrestricted battery (stay active)", onOpenBatteryOpt))
            }
            StaggerItem(1) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        text = if (pending.isEmpty()) "All permissions enabled" else "Required permissions (${pending.size} left)",
                        style = MaterialTheme.typography.titleMedium,
                        color = if (pending.isEmpty()) cs.secondary else cs.onSurface
                    )
                    if (pending.isEmpty()) {
                        Text(
                            "Every protection permission is active. Enabled items are automatically cleared from this list.",
                            color = cs.onSurfaceVariant,
                            fontSize = 12.sp
                        )
                    } else {
                        pending.forEach { (icon, label, action) ->
                            ServiceLinkRow(icon, label, "Tap to enable", false, action)
                        }
                    }
                }
            }
        }

        // Real-Time Protection & Optional Services
        item {
            StaggerItem(1) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text("Real-time protection", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    ToggleSettingRow("Real-time guard", "Enable live Accessibility & Message checks", realtimeEnabled, onToggleRealtime)
                    ToggleSettingRow("Local DNS Shield (VPN)", "Block phishing & mining pools on-device", vpnActive, { onToggleVpn() })
                    ServiceLinkRow(
                        Icons.Rounded.AccessibilityNew,
                        "Accessibility Link Guard",
                        if (perms.accessibilityConnected) "Enabled · live browser & NSFW auto-back" else "Tap to enable in Android Settings",
                        perms.accessibilityConnected,
                        onOpenAccessibilitySettings
                    )
                    ServiceLinkRow(
                        Icons.Rounded.NotificationsActive,
                        "Notification Message Guard",
                        if (perms.notifListenerConnected) "Enabled · offline SMS scam scan" else "Tap to enable in Android Settings",
                        perms.notifListenerConnected,
                        onOpenNotificationSettings
                    )
                }
            }
        }

        // Advanced Configuration: Smart DNS Rotator, Privacy Enhancer (Smart Restrict), IP Relay
        item {
            StaggerItem(2) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Tune, contentDescription = null, tint = cs.primary, modifier = Modifier.size(18.dp))
                        Text("Advanced configuration", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    }
                    Text("Encrypted DNS protocol", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    var dnsMode by remember { mutableStateOf(topStore.getEncryptedDnsMode()) }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        listOf("doh" to "DoH (HTTPS)", "dot" to "DoT (TLS)", "udp" to "Fast UDP").forEach { (id, label) ->
                            val selected = dnsMode == id
                            androidx.compose.material3.FilterChip(
                                selected = selected,
                                onClick = {
                                    dnsMode = id
                                    topStore.setEncryptedDnsMode(id)
                                    onRefresh()
                                },
                                label = { Text(label, fontSize = 11.sp) }
                            )
                        }
                    }
                    var rulesTick by remember { mutableIntStateOf(0) }
                    val catCounts = remember(dnsBlocks, rulesTick) { topStore.getDnsCategoryCounts() }
                    val totalCatBlocks = catCounts.values.sum()
                    if (totalCatBlocks > 0) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(LfBrand.RadiusInner))
                                .background(cs.surfaceContainer)
                                .padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    "DNS blocks by category ($totalCatBlocks)",
                                    color = cs.onSurface,
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                TextButton(onClick = { topStore.resetDnsCategoryCounts(); rulesTick++; onRefresh() }) {
                                    Text("Reset", color = cs.onSurfaceVariant, fontSize = 11.sp)
                                }
                            }
                            Text(
                                catCounts.entries.filter { it.value > 0 }.joinToString(" · ") { "${it.key}: ${it.value}" },
                                color = cs.onSurfaceVariant,
                                fontSize = 11.sp
                            )
                        }
                    }
                    var showDnsRulesDialog by remember { mutableStateOf(false) }
                    var customBlockCount by remember { mutableIntStateOf(topStore.getCustomBlocklist().size) }
                    TextButton(onClick = { showDnsRulesDialog = true }) {
                        Text(
                            "Custom DNS rules (${allowlist.size} allow · $customBlockCount block)",
                            color = cs.primary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (showDnsRulesDialog) {
                        CustomDnsRulesDialog(
                            store = topStore,
                            onChanged = {
                                customBlockCount = topStore.getCustomBlocklist().size
                                onRefresh()
                            },
                            onDismiss = { showDnsRulesDialog = false }
                        )
                    }
                    ToggleSettingRow(
                        "Smart DNS rotator",
                        "Rotates AdGuard, Cloudflare Sec, Quad9 & Mullvad · active: ${LocalDnsShieldService.currentUpstream}",
                        dnsRotatorEnabled,
                        onToggleDnsRotator
                    )
                    OutlinedTextField(
                        value = customDns,
                        onValueChange = onCustomDnsChange,
                        label = { Text("Custom DNS IPv4 (optional)", fontSize = 12.sp) },
                        placeholder = { Text("e.g. 94.140.14.14", color = cs.onSurfaceVariant) },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(LfBrand.RadiusInner),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = cs.primary,
                            unfocusedBorderColor = cs.outline,
                            focusedContainerColor = cs.surfaceContainer,
                            unfocusedContainerColor = cs.surfaceContainer,
                            focusedTextColor = cs.onSurface,
                            unfocusedTextColor = cs.onSurface
                        )
                    )
                    ToggleSettingRow(
                        "Privacy enhancer (Smart Restrict)",
                        "Blocks telemetry/analytics trackers while keeping Google & browsers working",
                        privacyEnhancerEnabled,
                        onTogglePrivacyEnhancer
                    )
                    Text(
                        "Live threat feeds (${if (liveFeedDomains > 0) "$liveFeedDomains domains active" else "built-in lists active"})",
                        color = cs.onSurface,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        if (feedStatusText.isNotBlank()) feedStatusText
                        else "Pulls public URLHaus phishing, AdAway ads & StevenBlack tracker lists directly to your device over HTTPS (zero telemetry).",
                        color = cs.onSurfaceVariant,
                        fontSize = 11.sp
                    )
                    TextButton(onClick = onUpdateFeeds, enabled = !isUpdatingFeeds) {
                        Text(
                            if (isUpdatingFeeds) "Updating threat feeds..." else "Update threat rules now",
                            color = cs.primary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    ToggleSettingRow(
                        "Daily auto-update (Wi-Fi only)",
                        "Refreshes phishing, ad & tracker lists silently in the background",
                        autoFeedUpdateEnabled,
                        onToggleAutoFeedUpdate
                    )
                    var scheduledScanEnabled by remember { mutableStateOf(topStore.isScheduledScanEnabled()) }
                    var downloadWatcherEnabled by remember { mutableStateOf(topStore.isDownloadWatcherEnabled()) }
                    ToggleSettingRow(
                        "Weekly background scan (charging)",
                        "Runs an app audit once a week while plugged in; notifies only on risks",
                        scheduledScanEnabled,
                        { enabled ->
                            scheduledScanEnabled = enabled
                            topStore.setScheduledScanEnabled(enabled)
                            com.lazyflow.security.data.ScheduledScanJobService.schedule(topCtx, enabled)
                        }
                    )
                    ToggleSettingRow(
                        "Live Downloads watcher",
                        "Silently scans new APKs, ZIPs & scripts in Downloads via Rust",
                        downloadWatcherEnabled,
                        { enabled ->
                            downloadWatcherEnabled = enabled
                            topStore.setDownloadWatcherEnabled(enabled)
                            if (enabled) com.lazyflow.security.realtime.DownloadWatcher.start(topCtx)
                            else com.lazyflow.security.realtime.DownloadWatcher.stop()
                        }
                    )
                    var showBypassDialog by remember { mutableStateOf(false) }
                    TextButton(onClick = { showBypassDialog = true }) {
                        Text(
                            "Bypass DNS Shield (${dnsBypassPackages.size} app${if (dnsBypassPackages.size == 1) "" else "s"})",
                            color = cs.primary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (showBypassDialog) {
                        DnsBypassPickerDialog(
                            selectedPackages = dnsBypassPackages,
                            onTogglePackage = onToggleDnsBypassPackage,
                            onDismiss = { showBypassDialog = false }
                        )
                    }
                    ToggleSettingRow(
                        "Ping optimizer (Fastest DNS)",
                        "Auto-picks lowest latency resolver · active: ${LocalDnsShieldService.currentUpstream} (${LocalDnsShieldService.lastLatencyMs} ms)",
                        pingOptEnabled,
                        onTogglePingOpt
                    )
                    TextButton(onClick = onRunDnsBenchmark, enabled = !isBenchmarkingDns) {
                        Text(
                            if (isBenchmarkingDns) "Benchmarking DNS resolvers..." else "Run DNS speed test & optimize",
                            color = cs.primary,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }
                    if (pingResults.isNotEmpty()) {
                        Column(
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(LfBrand.RadiusInner)).background(cs.surfaceContainer).padding(10.dp),
                            verticalArrangement = Arrangement.spacedBy(3.dp)
                        ) {
                            pingResults.forEach { (ip, label, ms) ->
                                Text(
                                    text = "$label ($ip): ${if (ms >= 9000L) "timeout" else "$ms ms"}",
                                    color = cs.onSurfaceVariant,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                    ToggleSettingRow(
                        "Real-time browser protection",
                        "Checks live URL bar for phishing, IP loggers & scams",
                        browserShieldEnabled,
                        onToggleBrowserShield
                    )
                    ToggleSettingRow(
                        "Auto-reject cookies (DNS sync block)",
                        "Blocks consent & cookie-sync tracker networks locally",
                        autoRejectCookies,
                        onToggleAutoRejectCookies
                    )
                    ToggleSettingRow(
                        "NSFW / adult content blocker",
                        "Blocks domains + SafeSearch Family DNS (1.1.1.3 & 94.140.14.15) + Accessibility auto-back",
                        nsfwEnabled,
                        onToggleNsfw
                    )
                    Text(
                        "Chrome tip: In Chrome Settings → Privacy → Use Secure DNS, set it to 'Use current service provider' (or OFF). Otherwise Chrome bypasses Android's local DNS Shield.",
                        color = cs.onSurfaceVariant,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                    ToggleSettingRow(
                        "Screen lockout / overlay guard",
                        "Detects fake virus / ransom lock screen text & alerts immediately",
                        overlayGuardEnabled,
                        onToggleOverlayGuard
                    )
                    Column(
                        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(LfBrand.RadiusInner)).background(cs.surfaceContainer).padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text("Fake browser fingerprint profile", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            "Honest limit: Android prevents apps from injecting scripts into Chrome's sandbox. Copy this synthetic User-Agent into privacy browsers (Brave/Firefox/Mull) to reduce tracking:",
                            color = cs.onSurfaceVariant,
                            fontSize = 11.sp
                        )
                        Text(fakeFpProfile, color = cs.onSurface, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                        TextButton(onClick = onRegenerateFp) {
                            Text("Generate new synthetic profile", color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                    ServiceLinkRow(
                        Icons.Rounded.PrivacyTip,
                        "Android Privacy & App Data",
                        "Review camera, location & background data permissions",
                        false,
                        onOpenPrivacySettings
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(LfBrand.RadiusInner))
                            .background(cs.surfaceContainer)
                            .padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Icon(Icons.Rounded.Router, contentDescription = null, tint = LfBrand.Caution, modifier = Modifier.size(18.dp))
                            Text("IP Rotator (Proxy / Relay)", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                        Text(
                            "Honest limit: non-rooted Android cannot change your real public ISP IP without routing through a VPN, Tor, or proxy relay. DNS rotation works immediately; configure a relay below or open Android VPN settings.",
                            color = cs.onSurfaceVariant,
                            fontSize = 11.sp,
                            lineHeight = 15.sp
                        )
                        OutlinedTextField(
                            value = ipProxyEndpoint,
                            onValueChange = onIpProxyChange,
                            placeholder = { Text("Optional SOCKS5/HTTP relay host:port", color = cs.onSurfaceVariant, fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = cs.primary,
                                unfocusedBorderColor = cs.outline,
                                focusedContainerColor = cs.surface,
                                unfocusedContainerColor = cs.surface,
                                focusedTextColor = cs.onSurface,
                                unfocusedTextColor = cs.onSurface
                            )
                        )
                        TextButton(onClick = onOpenVpnSettings) {
                            Text("Open Android VPN / Relay settings", color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }

        // Inbuilt Ad Blocker + Sponsor Blocker
        item {
            StaggerItem(2) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Icon(Icons.Rounded.Block, contentDescription = null, tint = cs.primary, modifier = Modifier.size(18.dp))
                        Text("Ad & sponsor blocker", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                    }
                    ToggleSettingRow("Ad blocker", "Block mobile ad & tracker networks via DNS", adBlockEnabled, onToggleAdBlock)
                    ToggleSettingRow("Sponsor blocker", "Block popunder, affiliate & sponsor redirects", sponsorBlockEnabled, onToggleSponsorBlock)
                }
            }
        }

        // Cryptojacking Telemetry & Vault / Allowlist
        item {
            StaggerItem(3) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .clickable { vaultOpen = !vaultOpen }
                        .padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Lock, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(10.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Vault, allowlist & miner monitor", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                            Text("${quarantine.size} isolated · ${allowlist.size} trusted · ${dnsBlocks.size} blocked · ${"%.1f".format(batteryTemp)}°C", color = cs.onSurfaceVariant, fontSize = 12.sp)
                        }
                        val rot by animateFloatAsState(if (vaultOpen) 180f else 0f, spring(stiffness = Spring.StiffnessMedium), label = "vrot")
                        Icon(Icons.Rounded.ExpandMore, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.rotate(rot))
                    }
                    AnimatedVisibility(visible = vaultOpen) {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.Bolt, contentDescription = null, tint = cs.primary, modifier = Modifier.size(16.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Cryptojacking status", color = cs.onSurface, fontSize = 13.sp, modifier = Modifier.weight(1f))
                                VerdictChip(minerVerdict.level)
                            }
                            TextButton(onClick = onRefresh) { Text("Refresh telemetry", color = cs.primary, fontSize = 12.sp) }
                            quarantine.forEach { q ->
                                Row(
                                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(LfBrand.RadiusInner)).background(cs.surfaceContainerHigh).padding(10.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(q.originalName, color = cs.onSurface, fontSize = 12.sp, modifier = Modifier.weight(1f))
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = "Delete", tint = LfBrand.Danger, modifier = Modifier.size(18.dp).clickable { onDeleteQuarantine(q.id) })
                                }
                            }
                            allowlist.forEach { item ->
                                Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                    Text(item, color = cs.onSurface, fontSize = 11.sp, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
                                    TextButton(onClick = { onRemoveAllowlist(item) }) { Text("Remove", color = cs.onSurfaceVariant, fontSize = 11.sp) }
                                }
                            }
                            dnsBlocks.take(8).forEach { b ->
                                Text("${b.domain} · ${b.ruleId}", color = cs.onSurfaceVariant, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
            }
        }

        // Honest Android boundaries & Attribution + In-App Updater & Changelog Viewer
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(LfBrand.RadiusCard))
                    .background(cs.surface)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(Icons.Rounded.Info, contentDescription = null, tint = cs.primary, modifier = Modifier.size(16.dp))
                    Text("Updates & changelog", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)
                }
                Text(
                    if (updateStatusText.isNotBlank()) updateStatusText
                    else "Installed: v${BuildConfig.VERSION_NAME} · Pulls official releases & Markdown changelog from GitHub.",
                    color = cs.onSurfaceVariant,
                    fontSize = 12.sp
                )
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    SpringPillButton(
                        text = if (isCheckingUpdate) "Checking..." else "Check updates",
                        onClick = onCheckUpdates,
                        enabled = !isCheckingUpdate,
                        modifier = Modifier.weight(1f)
                    )
                    SpringTonalButton(
                        text = "Changelog",
                        onClick = onViewChangelog,
                        enabled = !isCheckingUpdate
                    )
                }
                Spacer(Modifier.height(2.dp))
                Text(
                    "Non-rooted Android sandboxes prevent any antivirus from inspecting other apps' private /data/data storage or removing kernel rootkits. No tool guarantees 100% detection.",
                    color = cs.onSurfaceVariant,
                    fontSize = 12.sp
                )
            }
        }

        // Shizuku Enhanced Access (Optional) & VirusTotal Cross-Checker (Optional)
        item {
            val ctx = LocalContext.current
            val scopeLocal = rememberCoroutineScope()
            val storeLocal = remember { SecurityStore(ctx) }
            var shizukuStatus by remember { mutableStateOf(com.lazyflow.security.shizuku.ShizukuGuard.status(ctx)) }
            var shizukuReport by remember { mutableStateOf<com.lazyflow.security.shizuku.ShizukuAuditReport?>(null) }
            var isRunningShizuku by remember { mutableStateOf(false) }

            var vtKeyInput by remember { mutableStateOf(storeLocal.getVirusTotalApiKey()) }
            var vtStatusText by remember { mutableStateOf(if (vtKeyInput.isNotBlank()) "API key saved locally (hash & URL lookups only)" else "Optional · paste your free VirusTotal v3 API key") }
            var vtShowKey by remember { mutableStateOf(false) }

            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(LfBrand.RadiusCard))
                    .background(cs.surface)
                    .padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text("Cross-check & Shizuku (optional)", style = MaterialTheme.typography.titleMedium, color = cs.onSurface)

                // Shizuku section
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusInner))
                        .background(cs.surfaceContainer)
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Shizuku enhanced access", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                            Text(
                                when {
                                    shizukuStatus.granted -> "Connected · read-only sideload & CPU miner audit active"
                                    shizukuStatus.running -> "Shizuku running · tap Connect to authorize"
                                    shizukuStatus.installed -> "Installed · open Shizuku and tap Start"
                                    else -> "Not installed · optional for deeper non-root checks"
                                },
                                color = if (shizukuStatus.granted) cs.secondary else cs.onSurfaceVariant,
                                fontSize = 11.sp
                            )
                        }
                        TextButton(onClick = {
                            shizukuStatus = com.lazyflow.security.shizuku.ShizukuGuard.status(ctx)
                            when {
                                shizukuStatus.running && !shizukuStatus.granted -> {
                                    com.lazyflow.security.shizuku.ShizukuGuard.requestPermission {
                                        shizukuStatus = com.lazyflow.security.shizuku.ShizukuGuard.status(ctx)
                                    }
                                }
                                shizukuStatus.installed && !shizukuStatus.running -> {
                                    runCatching {
                                        ctx.packageManager.getLaunchIntentForPackage(com.lazyflow.security.shizuku.ShizukuGuard.SHIZUKU_PKG)
                                            ?.let { ctx.startActivity(it) }
                                    }
                                }
                                shizukuStatus.granted -> {
                                    if (!isRunningShizuku) {
                                        isRunningShizuku = true
                                        scopeLocal.launch {
                                            shizukuReport = com.lazyflow.security.shizuku.ShizukuGuard.runReadOnlyAudit(ctx)
                                            isRunningShizuku = false
                                        }
                                    }
                                }
                            }
                        }) {
                            Text(
                                when {
                                    shizukuStatus.granted -> if (isRunningShizuku) "Checking..." else "Cross-check"
                                    shizukuStatus.running -> "Connect"
                                    shizukuStatus.installed -> "Open"
                                    else -> "Refresh"
                                },
                                color = cs.primary,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold
                            )
                        }
                    }
                    var autoShizukuDeep by remember { mutableStateOf(storeLocal.isAutoShizukuDeepScanEnabled()) }
                    var selectedFinding by remember { mutableStateOf<com.lazyflow.security.shizuku.ShizukuFinding?>(null) }
                    var shizukuActionFeedback by remember { mutableStateOf("") }

                    ToggleSettingRow(
                        "Auto Shizuku deep scan",
                        "Automatically combines normal scans with Shizuku persistence, hijack & CPU miner checks",
                        autoShizukuDeep,
                        {
                            autoShizukuDeep = it
                            storeLocal.setAutoShizukuDeepScanEnabled(it)
                        }
                    )

                    if (shizukuActionFeedback.isNotBlank()) {
                        Text(shizukuActionFeedback, color = cs.primary, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                    }

                    shizukuReport?.let { rep ->
                        Text(rep.summary, color = if (rep.ok) cs.onSurface else LfBrand.Caution, fontSize = 11.sp, fontWeight = FontWeight.Medium)
                        if (rep.minerPortHits.isNotEmpty()) {
                            Text("Mining-port hex hit(s): ${rep.minerPortHits.joinToString()}", color = LfBrand.Danger, fontSize = 10.sp, fontFamily = FontFamily.Monospace)
                        }
                        rep.findings.take(12).forEach { f ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(cs.surface)
                                    .padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(f.packageName, color = cs.onSurface, fontSize = 11.sp, fontFamily = FontFamily.Monospace, maxLines = 1)
                                    Text(f.detail, color = cs.onSurfaceVariant, fontSize = 10.sp, maxLines = 1)
                                }
                                if (!f.isProtected) {
                                    TextButton(onClick = { selectedFinding = f }) {
                                        Text("Manage", color = cs.primary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                                    }
                                } else {
                                    Text("Protected", color = cs.onSurfaceVariant, fontSize = 10.sp)
                                }
                            }
                        }
                    }

                    selectedFinding?.let { finding ->
                        androidx.compose.material3.AlertDialog(
                            onDismissRequest = { selectedFinding = null },
                            title = { Text("Manage ${finding.packageName}") },
                            text = {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Text(finding.detail, color = cs.onSurfaceVariant, fontSize = 12.sp)
                                    Text("Choose a Shizuku action (never runs automatically):", color = cs.onSurface, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        SpringTonalButton(
                                            text = "Force stop",
                                            onClick = {
                                                selectedFinding = null
                                                scopeLocal.launch {
                                                    val res = com.lazyflow.security.shizuku.ShizukuGuard.forceStop(ctx, finding.packageName, allowlist)
                                                    shizukuActionFeedback = res.message
                                                }
                                            }
                                        )
                                        SpringTonalButton(
                                            text = "Revoke overlay",
                                            onClick = {
                                                selectedFinding = null
                                                scopeLocal.launch {
                                                    val res = com.lazyflow.security.shizuku.ShizukuGuard.revokeOverlay(ctx, finding.packageName, allowlist)
                                                    shizukuActionFeedback = res.message
                                                }
                                            }
                                        )
                                    }
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        SpringTonalButton(
                                            text = "Freeze",
                                            onClick = {
                                                selectedFinding = null
                                                scopeLocal.launch {
                                                    val res = com.lazyflow.security.shizuku.ShizukuGuard.freezeApp(ctx, finding.packageName, allowlist)
                                                    shizukuActionFeedback = res.message
                                                }
                                            }
                                        )
                                        TextButton(onClick = {
                                            val vtKey = storeLocal.getVirusTotalApiKey()
                                            if (vtKey.isBlank()) {
                                                shizukuActionFeedback = "Add a VirusTotal API key below first to hash-check ${finding.packageName}."
                                            } else {
                                                selectedFinding = null
                                                shizukuActionFeedback = "Checking ${finding.packageName} SHA-256 on VirusTotal..."
                                                scopeLocal.launch {
                                                    val hash = com.lazyflow.security.shizuku.ShizukuGuard.sha256OfPackage(ctx, finding.packageName)
                                                    if (hash == null) {
                                                        shizukuActionFeedback = "Could not read APK for ${finding.packageName}."
                                                    } else {
                                                        val vt = com.lazyflow.security.threat.VirusTotalClient.checkFileHash(vtKey, hash)
                                                        shizukuActionFeedback = "${finding.packageName}: ${vt.summary}"
                                                    }
                                                }
                                            }
                                        }) {
                                            Text("VT Hash Check", color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                        TextButton(onClick = {
                                            selectedFinding = null
                                            scopeLocal.launch {
                                                val res = com.lazyflow.security.shizuku.ShizukuGuard.uninstallApp(ctx, finding.packageName, allowlist)
                                                shizukuActionFeedback = res.message
                                                shizukuReport = com.lazyflow.security.shizuku.ShizukuGuard.runReadOnlyAudit(ctx, allowlist)
                                            }
                                        }) {
                                            Text("Uninstall", color = LfBrand.Danger, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                                        }
                                    }
                                }
                            },
                            confirmButton = { TextButton(onClick = { selectedFinding = null }) { Text("Close") } }
                        )
                    }
                }

                // Optional VirusTotal API section
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("VirusTotal API key (optional)", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Cross-checks file SHA-256 hashes & URLs against 70+ AV engines. Zero file uploads; key stays only on your phone.",
                        color = cs.onSurfaceVariant,
                        fontSize = 11.sp
                    )
                    OutlinedTextField(
                        value = vtKeyInput,
                        onValueChange = { vtKeyInput = it },
                        label = { Text("x-apikey") },
                        singleLine = true,
                        visualTransformation = if (vtShowKey) androidx.compose.ui.text.input.VisualTransformation.None
                        else androidx.compose.ui.text.input.PasswordVisualTransformation(),
                        trailingIcon = {
                            TextButton(onClick = { vtShowKey = !vtShowKey }) {
                                Text(if (vtShowKey) "Hide" else "Show", fontSize = 11.sp)
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(LfBrand.RadiusInner)
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        SpringPillButton(
                            text = "Save key",
                            onClick = {
                                storeLocal.setVirusTotalApiKey(vtKeyInput)
                                vtStatusText = if (vtKeyInput.isNotBlank()) "Saved locally · ready for cross-checks" else "Cleared VirusTotal key"
                            }
                        )
                        if (vtKeyInput.isNotBlank()) {
                            SpringTonalButton(
                                text = "Clear",
                                onClick = {
                                    vtKeyInput = ""
                                    storeLocal.setVirusTotalApiKey("")
                                    vtStatusText = "Cleared VirusTotal key"
                                }
                            )
                        }
                    }
                    Text(vtStatusText, color = cs.onSurfaceVariant, fontSize = 11.sp)
                }
            }
        }

    }
}

@Composable
private fun ThemeSwatchRow(
    label: String,
    selectedArgb: Long,
    swatches: List<Long>,
    onPick: (Long) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(label, color = cs.onSurfaceVariant, fontSize = 12.sp, fontWeight = FontWeight.Medium, modifier = Modifier.width(72.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            swatches.forEach { argb ->
                val isSelected = selectedArgb == argb
                Box(
                    modifier = Modifier
                        .size(28.dp)
                        .clip(CircleShape)
                        .background(Color(argb))
                        .border(
                            width = if (isSelected) 2.5.dp else 1.dp,
                            color = if (isSelected) cs.onSurface else Color.White.copy(alpha = 0.2f),
                            shape = CircleShape
                        )
                        .clickable { onPick(argb) }
                )
            }
        }
    }
}

@Composable
private fun ToggleSettingRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    val cs = MaterialTheme.colorScheme
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = cs.onSurface, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(subtitle, color = cs.onSurfaceVariant, fontSize = 12.sp)
        }
        Spacer(Modifier.width(10.dp))
        VisibleSwitch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun ServiceLinkRow(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String,
    connected: Boolean,
    onClick: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(LfBrand.RadiusInner))
            .background(cs.surfaceContainer)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(icon, contentDescription = null, tint = if (connected) cs.secondary else cs.onSurfaceVariant, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(title, color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.Medium)
            if (connected) {
                Text(subtitle, style = com.lazyflow.security.ui.theme.themedStatusTextStyle(11.sp, FontWeight.Medium))
            } else {
                Text(subtitle, color = cs.onSurfaceVariant, fontSize = 11.sp)
            }
        }
        Icon(Icons.AutoMirrored.Rounded.OpenInNew, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(16.dp))
    }
}

private fun formatTime(ms: Long): String = SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(ms))

@Composable
private fun CustomDnsRulesDialog(
    store: SecurityStore,
    onChanged: () -> Unit,
    onDismiss: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    var input by remember { mutableStateOf("") }
    var tab by remember { mutableIntStateOf(0) } // 0 = Blocklist, 1 = Allowlist
    var blocklist by remember { mutableStateOf(store.getCustomBlocklist().sorted()) }
    var allowlist by remember { mutableStateOf(store.getAllowlist().sorted()) }

    fun reload() {
        blocklist = store.getCustomBlocklist().sorted()
        allowlist = store.getAllowlist().sorted()
        onChanged()
    }

    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Custom DNS rules") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    androidx.compose.material3.FilterChip(
                        selected = tab == 0,
                        onClick = { tab = 0 },
                        label = { Text("Block (${blocklist.size})", fontSize = 11.sp) }
                    )
                    androidx.compose.material3.FilterChip(
                        selected = tab == 1,
                        onClick = { tab = 1 },
                        label = { Text("Allow (${allowlist.size})", fontSize = 11.sp) }
                    )
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        placeholder = { Text("example.com", fontSize = 12.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp)
                    )
                    TextButton(
                        enabled = input.isNotBlank(),
                        onClick = {
                            if (tab == 0) store.addCustomBlock(input) else store.addAllowlist(input)
                            input = ""
                            reload()
                        }
                    ) { Text("Add", color = cs.primary, fontWeight = FontWeight.SemiBold) }
                }
                val items = if (tab == 0) blocklist else allowlist
                if (items.isEmpty()) {
                    Text(
                        if (tab == 0) "No custom blocked domains yet." else "No allowed domains yet.",
                        color = cs.onSurfaceVariant,
                        fontSize = 12.sp
                    )
                } else {
                    LazyColumn(modifier = Modifier.height(200.dp)) {
                        items(items) { domain ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(domain, color = cs.onSurface, fontSize = 12.sp, modifier = Modifier.weight(1f))
                                TextButton(onClick = {
                                    if (tab == 0) store.removeCustomBlock(domain) else store.removeAllowlist(domain)
                                    reload()
                                }) { Text("Remove", color = LfBrand.Danger, fontSize = 11.sp) }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Done", color = cs.primary) }
        }
    )
}

@Composable
private fun DnsBypassPickerDialog(
    selectedPackages: Set<String>,
    onTogglePackage: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val cs = MaterialTheme.colorScheme
    var search by remember { mutableStateOf("") }
    val installedApps = remember {
        runCatching {
            val pm = context.packageManager
            pm.getInstalledApplications(0)
                .filter { it.packageName != context.packageName && pm.getLaunchIntentForPackage(it.packageName) != null }
                .map { it.packageName to pm.getApplicationLabel(it).toString() }
                .sortedBy { it.second.lowercase() }
        }.getOrDefault(emptyList())
    }
    val visible = remember(search, installedApps) {
        val q = search.trim().lowercase()
        if (q.isEmpty()) installedApps
        else installedApps.filter { it.second.lowercase().contains(q) || it.first.lowercase().contains(q) }
    }

    androidx.compose.material3.AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Bypass DNS Shield") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Selected apps bypass the local DNS Shield (useful for banking or local LAN apps). Reconnect DNS Shield after changing.",
                    color = cs.onSurfaceVariant,
                    fontSize = 12.sp
                )
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = { Text("Search apps...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().height(260.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    items(visible, key = { it.first }) { (pkg, label) ->
                        val checked = selectedPackages.contains(pkg)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (checked) cs.primaryContainer.copy(alpha = 0.55f) else cs.surfaceContainer)
                                .clickable { onTogglePackage(pkg) }
                                .padding(horizontal = 12.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(label, color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.Medium, maxLines = 1)
                                Text(pkg, color = cs.onSurfaceVariant, fontSize = 10.sp, maxLines = 1)
                            }
                            VisibleSwitch(checked = checked, onCheckedChange = { onTogglePackage(pkg) })
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Done") }
        }
    )
}
