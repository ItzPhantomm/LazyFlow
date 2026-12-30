package com.lazyflow.security.ui.screens

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Slider
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.lazyflow.security.core.NativeVault
import com.lazyflow.security.core.VaultCheckupReport
import com.lazyflow.security.core.VaultEntry
import com.lazyflow.security.ui.components.SpringPillButton
import com.lazyflow.security.ui.components.SpringTonalButton
import com.lazyflow.security.ui.components.StaggerItem
import com.lazyflow.security.ui.components.VerdictChip
import com.lazyflow.security.ui.theme.LfBrand
import com.lazyflow.security.vault.VaultManager
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.util.UUID

/**
 * Google Password Manager–style zero-knowledge vault screen.
 * Compatible with Android 8.0+ (including Android 13) with BiometricPrompt,
 * AutofillService, TOTP 2FA, Password Checkup + opt-in HIBP k-anonymity,
 * Passkey vault records, CSV import, and encrypted `.lfvault` backup.
 */
@Composable
fun PasswordVaultScreen(
    onLogEvent: (String, String, String) -> Unit,
    onSecureFlagChanged: (Boolean) -> Unit = {}
) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()
    val vault = remember { VaultManager(context) }

    var hasVault by remember { mutableStateOf(vault.hasVault()) }
    var unlocked by remember { mutableStateOf(VaultManager.isUnlocked()) }
    var entries by remember { mutableStateOf(VaultManager.cachedEntries ?: emptyList()) }
    var masterInput by remember { mutableStateOf("") }
    var confirmInput by remember { mutableStateOf("") }
    var authError by remember { mutableStateOf("") }
    var isBusy by remember { mutableStateOf(false) }

    var screenshotBlocked by remember { mutableStateOf(vault.isScreenshotBlocked()) }
    var fetchFavicons by remember { mutableStateOf(vault.isFaviconFetchEnabled()) }
    var autoLockSecs by remember { mutableIntStateOf(vault.getAutoLockSeconds()) }

    androidx.compose.runtime.DisposableEffect(screenshotBlocked) {
        onSecureFlagChanged(screenshotBlocked)
        onDispose { onSecureFlagChanged(false) }
    }

    var searchQuery by remember { mutableStateOf("") }
    var activeFilter by remember { mutableStateOf("all") } // "all" | "password" | "passkey" | "checkup"
    var showAddDialog by remember { mutableStateOf(false) }
    var editingEntry by remember { mutableStateOf<VaultEntry?>(null) }
    var showGenerator by remember { mutableStateOf(false) }
    var showEraseDialog by remember { mutableStateOf(false) }
    var confirmDeleteEntry by remember { mutableStateOf<VaultEntry?>(null) }
    var addPasskeyMode by remember { mutableStateOf(false) }
    var statusBanner by remember { mutableStateOf("") }
    var clipClearAtSec by remember { mutableLongStateOf(0L) }
    var clipClearLabel by remember { mutableStateOf("") }
    var hibpBreaches by remember { mutableStateOf<Map<String, Int>>(emptyMap()) }
    var isCheckingHibp by remember { mutableStateOf(false) }
    var tickSecs by remember { mutableLongStateOf(System.currentTimeMillis() / 1000L) }
    var pendingCsvEntries by remember { mutableStateOf<List<VaultEntry>?>(null) }
    var pendingRestoreBytes by remember { mutableStateOf<ByteArray?>(null) }
    var restorePassInput by remember { mutableStateOf("") }

    // Live 1-second ticker for RFC 6238 TOTP 2FA countdown
    LaunchedEffect(unlocked) {
        while (unlocked) {
            tickSecs = System.currentTimeMillis() / 1000L
            delay(1000L)
        }
    }

    val checkup: VaultCheckupReport = remember(entries) {
        NativeVault.auditVault(entries)
    }

    var showPasteCsvDialog by remember { mutableStateOf(false) }
    var pastedCsvText by remember { mutableStateOf("") }

    fun importCsvText(text: String) {
        if (text.isBlank()) {
            statusBanner = "Selected CSV is empty."
            return
        }
        val parsed = runCatching { vault.parseCsvImport(text) }.getOrDefault(emptyList())
        if (parsed.isNotEmpty()) {
            pendingCsvEntries = parsed
        } else {
            statusBanner = "No valid logins found in CSV (need url, username, password)."
        }
    }

    val backupRestorer = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null && unlocked) {
            scope.launch {
                val read = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    runCatching { context.contentResolver.openInputStream(uri)?.use { it.readBytes() } }
                }
                read.onSuccess { bytes ->
                    if (bytes != null && bytes.size > 40) {
                        pendingRestoreBytes = bytes
                        restorePassInput = ""
                    } else {
                        statusBanner = "Selected file is not a valid .lfvault backup."
                    }
                }.onFailure { err ->
                    statusBanner = "Could not open backup: ${err.message}"
                }
            }
        }
    }

    val fallbackBackupRestorer = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null && unlocked) {
            scope.launch {
                val read = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    runCatching { context.contentResolver.openInputStream(uri)?.use { it.readBytes() } }
                }
                read.onSuccess { bytes ->
                    if (bytes != null && bytes.size > 40) {
                        pendingRestoreBytes = bytes
                        restorePassInput = ""
                    } else {
                        statusBanner = "Selected file is not a valid .lfvault backup."
                    }
                }.onFailure { err ->
                    statusBanner = "Could not open backup: ${err.message}"
                }
            }
        }
    }

    fun handleCsvUri(uri: Uri?) {
        if (uri != null && unlocked) {
            scope.launch {
                val readResult = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    runCatching {
                        context.contentResolver.openInputStream(uri)?.use { stream ->
                            val maxBytes = 4 * 1024 * 1024
                            val out = java.io.ByteArrayOutputStream()
                            val buf = ByteArray(16384)
                            var total = 0
                            while (total < maxBytes) {
                                val n = stream.read(buf, 0, minOf(buf.size, maxBytes - total))
                                if (n <= 0) break
                                out.write(buf, 0, n)
                                total += n
                            }
                            out.toString(Charsets.UTF_8.name())
                        } ?: ""
                    }
                }
                readResult.onSuccess { text -> importCsvText(text) }
                    .onFailure { err ->
                        statusBanner = "Could not open file: ${err.message ?: "permission denied"}"
                    }
            }
        }
    }

    val csvImporter = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        handleCsvUri(uri)
    }

    val fallbackCsvPicker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        handleCsvUri(uri)
    }

    fun shareVaultBackupFallback() {
        scope.launch {
            val shareResult = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                runCatching {
                    val bytes = vault.exportEncryptedBytes()
                        ?: error("No vault file yet — save at least one login first.")
                    val outDir = java.io.File(context.cacheDir, "updates").apply { mkdirs() }
                    val outFile = java.io.File(outDir, "lazyflow-vault.lfvault")
                    outFile.writeBytes(bytes)
                    androidx.core.content.FileProvider.getUriForFile(
                        context,
                        "${context.packageName}.fileprovider",
                        outFile
                    )
                }
            }
            shareResult.onSuccess { shareUri ->
                val shareIntent = Intent(Intent.ACTION_SEND).apply {
                    type = "application/octet-stream"
                    putExtra(Intent.EXTRA_STREAM, shareUri)
                    putExtra(Intent.EXTRA_TITLE, "lazyflow-vault.lfvault")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                runCatching {
                    context.startActivity(Intent.createChooser(shareIntent, "Save encrypted backup"))
                }.onFailure {
                    statusBanner = "Could not open share sheet on this device."
                }
            }.onFailure { err ->
                statusBanner = "Backup failed: ${err.message ?: "no vault yet"}"
            }
        }
    }

    val backupExporter = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                val result = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    runCatching {
                        val bytes = vault.exportEncryptedBytes()
                            ?: error("No vault file yet — save at least one login first.")
                        context.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                            ?: error("Could not write to selected location.")
                    }
                }
                result.onSuccess {
                    statusBanner = "Encrypted .lfvault backup saved."
                    onLogEvent("Vault backup exported", "Saved encrypted LFV1 archive", "clean")
                }.onFailure { err ->
                    statusBanner = "Backup failed: ${err.message ?: "permission error"}"
                }
            }
        }
    }

    fun launchBiometricUnlock() {
        if (activity == null) return
        val pass = vault.getBiometricPassphrase() ?: run {
            authError = "Unlock once with master passphrase to enable biometric/pattern unlock."
            return
        }
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.BIOMETRIC_WEAK or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock LazyFlow Vault")
            .setSubtitle("Use fingerprint, face, pattern, PIN, or password")
            .setAllowedAuthenticators(authenticators)
            .build()
        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(context),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    scope.launch {
                        isBusy = true
                        vault.unlockWithPassphrase(pass).onSuccess { list ->
                            entries = list
                            unlocked = true
                            authError = ""
                        }.onFailure {
                            authError = it.message ?: "Unlock failed."
                        }
                        isBusy = false
                    }
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON && errorCode != BiometricPrompt.ERROR_USER_CANCELED) {
                        authError = errString.toString()
                    }
                }
            }
        )
        prompt.authenticate(promptInfo)
    }

    val cs = MaterialTheme.colorScheme

    if (!unlocked) {
        // ---------- Lock / Create Vault Screen ----------
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = LfBrand.ScreenPad, vertical = 20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                StaggerItem(0) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(LfBrand.RadiusHero))
                            .background(cs.surface)
                            .padding(22.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        Box(
                            modifier = Modifier.size(62.dp).clip(CircleShape).background(cs.primaryContainer),
                            contentAlignment = Alignment.Center
                        ) {
                            Icon(Icons.Rounded.Lock, contentDescription = null, tint = cs.primary, modifier = Modifier.size(30.dp))
                        }
                        Text(
                            text = if (hasVault) "Unlock Password Vault" else "Create Password Vault",
                            style = MaterialTheme.typography.titleLarge,
                            color = cs.onSurface
                        )
                        Text(
                            text = if (hasVault)
                                "Zero-knowledge Argon2id + XChaCha20-Poly1305 vault. Works offline on Android 13+ with anti-phishing Autofill."
                            else
                                "Pick a strong master passphrase. Zero cloud storage — only your key can decrypt this vault.",
                            color = cs.onSurfaceVariant,
                            fontSize = 13.sp
                        )
                        OutlinedTextField(
                            value = masterInput,
                            onValueChange = { masterInput = it; authError = "" },
                            label = { Text("Master passphrase") },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(LfBrand.RadiusInner),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = cs.primary,
                                unfocusedBorderColor = cs.outline
                            )
                        )
                        if (!hasVault) {
                            OutlinedTextField(
                                value = confirmInput,
                                onValueChange = { confirmInput = it; authError = "" },
                                label = { Text("Confirm master passphrase") },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(LfBrand.RadiusInner),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = cs.primary,
                                    unfocusedBorderColor = cs.outline
                                )
                            )
                        }
                        if (authError.isNotBlank()) {
                            Text(authError, color = LfBrand.Danger, fontSize = 12.sp)
                        }
                        SpringPillButton(
                            text = when {
                                isBusy -> "Decrypting..."
                                hasVault -> "Unlock vault"
                                else -> "Create encrypted vault"
                            },
                            enabled = !isBusy,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                if (!hasVault) {
                                    if (masterInput.length < 6) {
                                        authError = "Use at least 6 characters for your master passphrase."
                                        return@SpringPillButton
                                    }
                                    if (masterInput != confirmInput) {
                                        authError = "Passphrases do not match."
                                        return@SpringPillButton
                                    }
                                    scope.launch {
                                        isBusy = true
                                        vault.createVault(masterInput, enableBiometric = true).onSuccess { list ->
                                            entries = list
                                            hasVault = true
                                            unlocked = true
                                            masterInput = ""
                                            confirmInput = ""
                                            onLogEvent("Vault created", "Argon2id + XChaCha20-Poly1305 active", "clean")
                                        }.onFailure { authError = it.message ?: "Could not create vault." }
                                        isBusy = false
                                    }
                                } else {
                                    scope.launch {
                                        isBusy = true
                                        val entered = masterInput
                                        vault.unlockWithPassphrase(entered).onSuccess { list ->
                                            entries = list
                                            unlocked = true
                                            masterInput = ""
                                            if (!vault.isBiometricEnabled()) {
                                                vault.saveWrappedPassphrase(entered)
                                            }
                                        }.onFailure { authError = it.message ?: "Wrong passphrase." }
                                        isBusy = false
                                    }
                                }
                            }
                        )
                        if (hasVault && vault.isBiometricEnabled()) {
                            SpringTonalButton(
                                text = "Unlock with biometric / pattern",
                                icon = Icons.Rounded.Fingerprint,
                                modifier = Modifier.fillMaxWidth(),
                                onClick = ::launchBiometricUnlock
                            )
                        }
                    }
                }
            }
        }
        return
    }

    // ---------- Unlocked Vault Screen ----------
    val filtered = entries.filter { e ->
        val matchesType = when (activeFilter) {
            "password" -> e.entryType == "password"
            "passkey" -> e.entryType == "passkey"
            "checkup" -> checkup.findings.any { it.entryId == e.id } || hibpBreaches.containsKey(e.id)
            else -> true
        }
        val q = searchQuery.trim().lowercase()
        val matchesSearch = q.isEmpty() ||
            e.title.lowercase().contains(q) ||
            e.username.lowercase().contains(q) ||
            e.url.lowercase().contains(q)
        matchesType && matchesSearch
    }.sortedBy { it.title.lowercase() }

    var selectedGroupKey by remember { mutableStateOf<String?>(null) }

    // Group logins by normalized domain / package / title (Google Password Manager style)
    val groupedApps = remember(filtered) {
        filtered.groupBy { groupKeyFor(it) }
            .map { (key, list) ->
                val display = when {
                    key.contains(".") && !key.startsWith("com.") && !key.startsWith("org.") && !key.startsWith("net.") -> key
                    else -> list.firstOrNull()?.title?.ifBlank { key } ?: key
                }
                AppGroup(key = key, displayName = display, entries = list)
            }
            .sortedBy { it.displayName.lowercase() }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = LfBrand.ScreenPad, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Password Checkup Hero Card (Google Password Manager style)
        item {
            StaggerItem(0) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(LfBrand.RadiusHero))
                        .background(cs.surface)
                        .padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Password Vault", style = MaterialTheme.typography.titleLarge, color = cs.onSurface)
                            Text(
                                "${checkup.totalEntries} saved · ${checkup.passkeyCount} passkeys · Health ${checkup.score}/100",
                                color = cs.onSurfaceVariant,
                                fontSize = 12.sp
                            )
                        }
                        IconButton(onClick = {
                            VaultManager.lockSession()
                            unlocked = false
                            entries = emptyList()
                        }) {
                            Icon(Icons.Rounded.Lock, contentDescription = "Lock vault", tint = cs.onSurfaceVariant)
                        }
                    }
                    LinearProgressIndicator(
                        progress = { (checkup.score / 100f).coerceIn(0.05f, 1f) },
                        modifier = Modifier.fillMaxWidth().height(7.dp),
                        color = when {
                            checkup.score >= 80 -> cs.secondary
                            checkup.score >= 55 -> LfBrand.Caution
                            else -> LfBrand.Danger
                        },
                        trackColor = cs.surfaceContainerHigh,
                        strokeCap = StrokeCap.Round
                    )
                    Text(
                        "${checkup.weakCount} weak · ${checkup.reusedCount} reused · ${hibpBreaches.size} breached (HIBP)",
                        color = cs.onSurfaceVariant,
                        fontSize = 12.sp
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        SpringPillButton(
                            text = "Add login",
                            icon = Icons.Rounded.Add,
                            modifier = Modifier.weight(1f),
                            onClick = { addPasskeyMode = false; showAddDialog = true }
                        )
                        SpringTonalButton(
                            text = "Passkey",
                            icon = Icons.Rounded.Key,
                            onClick = { addPasskeyMode = true; showAddDialog = true }
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
                        TextButton(onClick = { showGenerator = true }) {
                            Icon(Icons.Rounded.AutoAwesome, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Generator", fontSize = 12.sp)
                        }
                        TextButton(
                            enabled = !isCheckingHibp,
                            onClick = {
                                isCheckingHibp = true
                                statusBanner = "Checking breaches via k-anonymity..."
                                scope.launch {
                                    val found = vault.checkHibpBreaches(entries)
                                    hibpBreaches = found
                                    statusBanner = if (found.isEmpty()) "0 breached passwords found." else "${found.size} breached password(s) flagged!"
                                    isCheckingHibp = false
                                }
                            }
                        ) {
                            Icon(Icons.Rounded.Security, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(if (isCheckingHibp) "Checking..." else "Breach check", fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        if (clipClearAtSec > tickSecs) {
            val remaining = (clipClearAtSec - tickSecs).coerceAtLeast(1L)
            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(cs.secondaryContainer.copy(alpha = 0.65f))
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text(
                        "$clipClearLabel copied · clears in ${remaining}s",
                        color = cs.onSecondaryContainer,
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Medium
                    )
                    TextButton(onClick = {
                        vault.copySensitive("", "", autoClearMs = 0L)
                        clipClearAtSec = 0L
                        statusBanner = "Clipboard cleared."
                    }) {
                        Text("Clear now", color = cs.primary, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
        if (statusBanner.isNotBlank()) {
            item {
                Text(statusBanner, color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.Medium, modifier = Modifier.padding(horizontal = 6.dp))
            }
        }

        // Search + Filter Chips + Autofill / Backup bar
        item {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    placeholder = { Text("Search sites, apps, or emails") },
                    leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(LfBrand.RadiusInner),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = cs.primary,
                        unfocusedBorderColor = cs.outlineVariant,
                        focusedContainerColor = cs.surface,
                        unfocusedContainerColor = cs.surface
                    )
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf("all" to "All", "password" to "Passwords", "passkey" to "Passkeys", "checkup" to "Issues").forEach { (id, lbl) ->
                        FilterChip(
                            selected = activeFilter == id,
                            onClick = { activeFilter = id },
                            label = { Text(lbl, fontSize = 12.sp) }
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    TextButton(onClick = {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                            runCatching {
                                context.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                                    data = Uri.parse("package:${context.packageName}")
                                })
                            }
                        }
                    }) { Text("Set Autofill", fontSize = 12.sp, color = cs.primary) }
                    TextButton(onClick = {
                        runCatching { csvImporter.launch(arrayOf("text/*", "application/*", "*/*")) }
                            .recoverCatching { fallbackCsvPicker.launch("*/*") }
                            .onFailure { showPasteCsvDialog = true }
                    }) {
                        Text("Import CSV", fontSize = 12.sp, color = cs.onSurfaceVariant)
                    }
                    TextButton(onClick = {
                        runCatching { backupExporter.launch("lazyflow-vault.lfvault") }
                            .onFailure { shareVaultBackupFallback() }
                    }) {
                        Text("Backup", fontSize = 12.sp, color = cs.onSurfaceVariant)
                    }
                }
                // Compact Vault Privacy & Data card (Icons, FLAG_SECURE, Auto-lock, Restore, Erase)
                var showPrivacyBar by remember { mutableStateOf(false) }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.surface)
                        .clickable { showPrivacyBar = !showPrivacyBar }
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Security, contentDescription = null, tint = cs.primary, modifier = Modifier.size(17.dp))
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "Vault privacy, icons & data",
                            color = cs.onSurface,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f)
                        )
                        Icon(
                            Icons.Rounded.ExpandMore,
                            contentDescription = null,
                            tint = cs.onSurfaceVariant,
                            modifier = Modifier.size(18.dp).rotate(if (showPrivacyBar) 180f else 0f)
                        )
                    }
                    AnimatedVisibility(visible = showPrivacyBar) {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Fetch website icons", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                    Text("Optional · cached offline once loaded", color = cs.onSurfaceVariant, fontSize = 11.sp)
                                }
                                com.lazyflow.security.ui.components.VisibleSwitch(
                                    checked = fetchFavicons,
                                    onCheckedChange = {
                                        fetchFavicons = it
                                        vault.setFaviconFetchEnabled(it)
                                    }
                                )
                            }
                            Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text("Block screenshots", color = cs.onSurface, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                    Text("Hides vault in screenshots & Recents (FLAG_SECURE)", color = cs.onSurfaceVariant, fontSize = 11.sp)
                                }
                                com.lazyflow.security.ui.components.VisibleSwitch(
                                    checked = screenshotBlocked,
                                    onCheckedChange = {
                                        screenshotBlocked = it
                                        vault.setScreenshotBlocked(it)
                                    }
                                )
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                                Text("Auto-lock:", color = cs.onSurfaceVariant, fontSize = 11.sp)
                                listOf(30 to "30s", 60 to "1m", 300 to "5m", 0 to "Off").forEach { (sec, lbl) ->
                                    FilterChip(
                                        selected = autoLockSecs == sec,
                                        onClick = {
                                            autoLockSecs = sec
                                            vault.setAutoLockSeconds(sec)
                                        },
                                        label = { Text(lbl, fontSize = 11.sp) }
                                    )
                                }
                            }
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                TextButton(onClick = {
                                    runCatching { backupRestorer.launch(arrayOf("*/*")) }
                                        .recoverCatching { fallbackBackupRestorer.launch("*/*") }
                                        .onFailure { statusBanner = "No file picker available to restore backup." }
                                }) {
                                    Text("Restore backup", fontSize = 12.sp, color = cs.primary, fontWeight = FontWeight.SemiBold)
                                }
                                TextButton(onClick = { showEraseDialog = true }) {
                                    Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = LfBrand.Danger, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Erase data", fontSize = 12.sp, color = LfBrand.Danger, fontWeight = FontWeight.SemiBold)
                                }
                            }
                        }
                    }
                }
                // Beginner-friendly Chrome & Google Password Manager setup card
                var showGuide by remember { mutableStateOf(false) }
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .animateContentSize(spring(stiffness = Spring.StiffnessMedium))
                        .clip(RoundedCornerShape(LfBrand.RadiusCard))
                        .background(cs.primaryContainer.copy(alpha = 0.55f))
                        .clickable { showGuide = !showGuide }
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "Using Chrome or Google Password Manager? Tap for 3-step setup",
                            color = cs.onPrimaryContainer,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f)
                        )
                        Icon(
                            Icons.Rounded.ExpandMore,
                            contentDescription = null,
                            tint = cs.onPrimaryContainer,
                            modifier = Modifier.size(18.dp).rotate(if (showGuide) 180f else 0f)
                        )
                    }
                    AnimatedVisibility(visible = showGuide) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                "1. Tap 'Set Autofill' above and pick LazyFlow Passwords.\n" +
                                    "2. In Chrome → Settings → Autofill services, choose 'Autofill using another service' (otherwise Chrome forces its own popup).\n" +
                                    "3. To bring in your Google passwords: open passwords.google.com → Settings → Export passwords → CSV, then tap 'Import CSV' above.",
                                color = cs.onPrimaryContainer,
                                fontSize = 12.sp,
                                lineHeight = 17.sp
                            )
                            TextButton(onClick = {
                                runCatching {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://passwords.google.com/options")))
                                }
                            }) {
                                Text("Open Google Password Manager export", color = cs.primary, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                            }
                        }
                    }
                }
            }
        }

        if (filtered.isEmpty()) {
            item {
                Column(
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(LfBrand.RadiusCard)).background(cs.surface).padding(22.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(Icons.Rounded.Password, contentDescription = null, tint = cs.onSurfaceVariant, modifier = Modifier.size(28.dp))
                    Spacer(Modifier.height(6.dp))
                    Text("No entries here yet", color = cs.onSurface, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                    Text("Tap Add login, Passkey, or Import CSV from Google/Chrome/Bitwarden.", color = cs.onSurfaceVariant, fontSize = 12.sp)
                }
            }
        } else {
            items(groupedApps, key = { it.key }) { group ->
                val groupHasBreach = group.entries.any { hibpBreaches.containsKey(it.id) }
                val groupHasIssue = group.entries.any { e -> checkup.findings.any { it.entryId == e.id } }
                val hasPasskey = group.entries.any { it.entryType == "passkey" }
                AppGroupRow(
                    group = group,
                    vault = vault,
                    allowFaviconNetwork = fetchFavicons,
                    hasBreach = groupHasBreach,
                    hasIssue = groupHasIssue,
                    hasPasskey = hasPasskey,
                    onClick = { selectedGroupKey = group.key }
                )
            }
        }

        item {
            Text(
                "Android 13+ compatible: BiometricPrompt, AutofillService (with anti-phishing refusal), TOTP 2FA, k-anonymity breach check, sensitive clipboard auto-clear, and local passkey records. System-wide browser passkey sync requires Android 14+ Credential Provider.",
                color = cs.onSurfaceVariant,
                fontSize = 11.sp,
                lineHeight = 15.sp,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 6.dp)
            )
        }
    }

    // Google Password Manager–style popup showing all accounts for the tapped app/site
    val activeGroup = selectedGroupKey?.let { key -> groupedApps.find { it.key == key } }
    if (activeGroup != null) {
        AppAccountsPopup(
            group = activeGroup,
            vault = vault,
            allowFaviconNetwork = fetchFavicons,
            tickSecs = tickSecs,
            hibpBreaches = hibpBreaches,
            findings = checkup.findings.map { it.entryId }.toSet(),
            onDismiss = { selectedGroupKey = null },
            onCopy = { label, value ->
                vault.copySensitive(label, value)
                clipClearLabel = label
                clipClearAtSec = (System.currentTimeMillis() / 1000L) + 30L
                statusBanner = ""
            },
            onEdit = { entry ->
                editingEntry = entry
                showAddDialog = true
            },
            onDelete = { entry ->
                confirmDeleteEntry = entry
            }
        )
    }

    if (showPasteCsvDialog) {
        AlertDialog(
            onDismissRequest = { showPasteCsvDialog = false },
            title = { Text("Paste CSV Logins") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "No file picker responded, so paste your exported Chrome / Google Password Manager CSV text here.",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = pastedCsvText,
                        onValueChange = { pastedCsvText = it },
                        label = { Text("name,url,username,password...") },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(140.dp)
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    importCsvText(pastedCsvText)
                    pastedCsvText = ""
                    showPasteCsvDialog = false
                }) { Text("Import") }
            },
            dismissButton = {
                TextButton(onClick = { showPasteCsvDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showAddDialog) {
        val editing = editingEntry
        AddEntryDialog(
            isPasskey = editing?.entryType == "passkey" || (editing == null && addPasskeyMode),
            existing = editing,
            onDismiss = { showAddDialog = false; editingEntry = null },
            onSave = { savedEntry ->
                showAddDialog = false
                editingEntry = null
                scope.launch {
                    val next = if (editing != null) {
                        entries.map { if (it.id == editing.id) savedEntry else it }
                    } else {
                        entries + savedEntry
                    }
                    vault.saveEntries(next).onSuccess {
                        entries = next
                        statusBanner = if (editing != null) "Updated ${savedEntry.title}." else "Saved ${savedEntry.title} encrypted."
                    }
                }
            },
            vault = vault
        )
    }

    pendingCsvEntries?.let { parsed ->
        SelectiveCsvImportDialog(
            parsedEntries = parsed,
            onDismiss = { pendingCsvEntries = null },
            onImportSelected = { selected ->
                pendingCsvEntries = null
                if (selected.isNotEmpty()) {
                    scope.launch {
                        val merged = (entries + selected).distinctBy { "${it.title}|${it.url}|${it.username}" }
                        vault.saveEntries(merged).onSuccess {
                            entries = merged
                            statusBanner = "Imported ${selected.size} login(s) locally."
                            onLogEvent("Vault CSV import", "${selected.size} logins imported", "clean")
                        }.onFailure { err ->
                            statusBanner = "Could not save imported logins: ${err.message}"
                        }
                    }
                }
            }
        )
    }

    pendingRestoreBytes?.let { backupBytes ->
        AlertDialog(
            onDismissRequest = { pendingRestoreBytes = null },
            title = { Text("Restore Encrypted Backup") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Enter the master passphrase used when this .lfvault backup was created.", fontSize = 12.sp)
                    OutlinedTextField(
                        value = restorePassInput,
                        onValueChange = { restorePassInput = it },
                        label = { Text("Backup passphrase") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation()
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val pw = restorePassInput
                    pendingRestoreBytes = null
                    scope.launch {
                        vault.importEncryptedBytes(backupBytes, pw).onSuccess { merged ->
                            entries = merged
                            statusBanner = "Restored backup · ${merged.size} total entries."
                            onLogEvent("Vault backup restored", "${merged.size} entries active", "clean")
                        }.onFailure { err ->
                            statusBanner = "Restore failed: ${err.message ?: "wrong passphrase"}"
                        }
                    }
                }) { Text("Restore") }
            },
            dismissButton = {
                TextButton(onClick = { pendingRestoreBytes = null }) { Text("Cancel") }
            }
        )
    }

    confirmDeleteEntry?.let { target ->
        AlertDialog(
            onDismissRequest = { confirmDeleteEntry = null },
            title = { Text("Delete saved account?") },
            text = {
                Text(
                    "Remove ${target.username.ifBlank { target.title }} (${target.title}) from your LazyFlow vault? This cannot be undone.",
                    fontSize = 13.sp
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmDeleteEntry = null
                    scope.launch {
                        val next = entries.filterNot { it.id == target.id }
                        vault.saveEntries(next).onSuccess {
                            entries = next
                            statusBanner = "Removed ${target.username.ifBlank { target.title }}"
                            if (activeGroup?.entries?.size ?: 0 <= 1) selectedGroupKey = null
                        }
                    }
                }) { Text("Delete", color = LfBrand.Danger, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteEntry = null }) { Text("Cancel") }
            }
        )
    }

    if (showEraseDialog) {
        AlertDialog(
            onDismissRequest = { showEraseDialog = false },
            title = { Text("Erase all vault data?") },
            text = {
                Text(
                    "This permanently deletes all saved passwords, passkeys, 2FA secrets, cached website icons, and your wrapped biometric key from this device. Export a backup first if you need a copy.",
                    fontSize = 13.sp
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showEraseDialog = false
                    vault.eraseAllVaultData()
                    hasVault = false
                    unlocked = false
                    entries = emptyList()
                    selectedGroupKey = null
                    hibpBreaches = emptyMap()
                    statusBanner = ""
                    onLogEvent("Vault erased", "All saved passwords deleted locally", "caution")
                }) { Text("Erase everything", color = LfBrand.Danger, fontWeight = FontWeight.SemiBold) }
            },
            dismissButton = {
                TextButton(onClick = { showEraseDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showGenerator) {
        GeneratorDialog(
            onDismiss = { showGenerator = false },
            onCopy = { pw ->
                vault.copySensitive("Generated password", pw)
                clipClearLabel = "Generated password"
                clipClearAtSec = (System.currentTimeMillis() / 1000L) + 30L
                statusBanner = ""
                showGenerator = false
            }
        )
    }
}

private data class AppGroup(
    val key: String,
    val displayName: String,
    val entries: List<VaultEntry>
)

private fun groupKeyFor(entry: VaultEntry): String {
    val rawUrl = entry.url.trim()
    val host = if (rawUrl.isNotBlank()) {
        runCatching {
            val withScheme = if (rawUrl.contains("://")) rawUrl else "https://$rawUrl"
            java.net.URI(withScheme).host?.removePrefix("www.")?.lowercase().orEmpty()
        }.getOrDefault("")
    } else ""
    if (host.isNotBlank()) return host
    if (entry.packageName.isNotBlank()) return entry.packageName.lowercase()
    return entry.title.trim().lowercase().ifBlank { "other" }
}

@Composable
private fun VaultSiteIcon(
    group: AppGroup,
    vault: VaultManager,
    allowNetwork: Boolean,
    sizeDp: androidx.compose.ui.unit.Dp = 40.dp
) {
    val context = LocalContext.current
    val cs = MaterialTheme.colorScheme
    val allPasskeys = group.entries.all { it.entryType == "passkey" }
    val firstPkg = remember(group.key) { group.entries.firstOrNull { it.packageName.isNotBlank() }?.packageName.orEmpty() }
    val domain = remember(group.key) {
        if (group.key.contains(".") && !group.key.startsWith("com.") && !group.key.startsWith("org.") && !group.key.startsWith("net.")) group.key
        else ""
    }

    val appIconBitmap = remember(firstPkg) {
        if (firstPkg.isBlank()) null
        else runCatching {
            val drawable = context.packageManager.getApplicationIcon(firstPkg)
            val w = drawable.intrinsicWidth.coerceIn(48, 128)
            val h = drawable.intrinsicHeight.coerceIn(48, 128)
            val bmp = android.graphics.Bitmap.createBitmap(w, h, android.graphics.Bitmap.Config.ARGB_8888)
            val canvas = android.graphics.Canvas(bmp)
            drawable.setBounds(0, 0, canvas.width, canvas.height)
            drawable.draw(canvas)
            bmp
        }.getOrNull()
    }

    var faviconBitmap by remember(domain, allowNetwork) { mutableStateOf<android.graphics.Bitmap?>(null) }
    LaunchedEffect(domain, allowNetwork) {
        if (appIconBitmap == null && domain.isNotBlank()) {
            faviconBitmap = vault.loadOrCacheFavicon(domain, allowNetwork = allowNetwork)
        }
    }

    val shownBitmap = appIconBitmap ?: faviconBitmap
    Box(
        modifier = Modifier
            .size(sizeDp)
            .clip(CircleShape)
            .background(if (allPasskeys) cs.secondaryContainer else cs.primaryContainer),
        contentAlignment = Alignment.Center
    ) {
        when {
            shownBitmap != null -> androidx.compose.foundation.Image(
                bitmap = shownBitmap.asImageBitmap(),
                contentDescription = null,
                modifier = Modifier.fillMaxSize().clip(CircleShape)
            )
            allPasskeys -> Icon(
                Icons.Rounded.Key,
                contentDescription = null,
                tint = cs.onSecondaryContainer,
                modifier = Modifier.size(sizeDp * 0.48f)
            )
            else -> Text(
                group.displayName.take(1).uppercase().ifBlank { "?" },
                color = cs.onPrimaryContainer,
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp
            )
        }
    }
}

@Composable
private fun AppGroupRow(
    group: AppGroup,
    vault: VaultManager,
    allowFaviconNetwork: Boolean,
    hasBreach: Boolean,
    hasIssue: Boolean,
    hasPasskey: Boolean,
    onClick: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .background(cs.surface)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        VaultSiteIcon(group = group, vault = vault, allowNetwork = allowFaviconNetwork, sizeDp = 40.dp)
        Spacer(Modifier.width(14.dp))
        Text(
            text = group.displayName,
            color = cs.onSurface,
            fontSize = 15.sp,
            fontWeight = FontWeight.Medium,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f)
        )
        if (hasBreach) {
            VerdictChip("high_risk")
            Spacer(Modifier.width(8.dp))
        } else if (hasIssue) {
            VerdictChip("caution")
            Spacer(Modifier.width(8.dp))
        }
        if (group.entries.size > 1) {
            Text(
                text = "${group.entries.size} accounts",
                color = cs.onSurfaceVariant,
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium
            )
        }
    }
}

@Composable
private fun AppAccountsPopup(
    group: AppGroup,
    vault: VaultManager,
    allowFaviconNetwork: Boolean,
    tickSecs: Long,
    hibpBreaches: Map<String, Int>,
    findings: Set<String>,
    onDismiss: () -> Unit,
    onCopy: (String, String) -> Unit,
    onEdit: (VaultEntry) -> Unit,
    onDelete: (VaultEntry) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    androidx.compose.ui.window.Dialog(
        onDismissRequest = onDismiss,
        properties = androidx.compose.ui.window.DialogProperties(usePlatformDefaultWidth = false)
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(androidx.compose.ui.graphics.Color(0x88000000))
                .clickable(onClick = onDismiss),
            contentAlignment = Alignment.BottomCenter
        ) {
            androidx.compose.material3.Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable(enabled = false) {}
                    .padding(top = 72.dp),
                shape = RoundedCornerShape(topStart = 30.dp, topEnd = 30.dp),
                color = cs.surfaceContainerLow,
                tonalElevation = 6.dp
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 20.dp, vertical = 18.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .align(Alignment.CenterHorizontally)
                            .width(38.dp)
                            .height(4.dp)
                            .clip(CircleShape)
                            .background(cs.outlineVariant)
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        VaultSiteIcon(group = group, vault = vault, allowNetwork = allowFaviconNetwork, sizeDp = 44.dp)
                        Spacer(Modifier.width(14.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                group.displayName,
                                color = cs.onSurface,
                                fontSize = 19.sp,
                                fontWeight = FontWeight.SemiBold,
                                letterSpacing = (-0.3).sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                if (group.entries.size == 1) "1 saved account" else "${group.entries.size} saved accounts",
                                color = cs.onSurfaceVariant,
                                fontSize = 12.sp
                            )
                        }
                        SpringTonalButton(text = "Done", onClick = onDismiss)
                    }

                    LazyColumn(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        contentPadding = PaddingValues(bottom = 18.dp)
                    ) {
                        items(group.entries.size) { index ->
                            val entry = group.entries[index]
                            AccountCopyCard(
                                entry = entry,
                                accountNumber = if (group.entries.size > 1) index + 1 else null,
                                tickSecs = tickSecs,
                                breachCount = hibpBreaches[entry.id],
                                hasIssue = findings.contains(entry.id),
                                onCopy = onCopy,
                                onEdit = { onEdit(entry) },
                                onDelete = { onDelete(entry) }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AccountCopyCard(
    entry: VaultEntry,
    accountNumber: Int?,
    tickSecs: Long,
    breachCount: Int?,
    hasIssue: Boolean,
    onCopy: (String, String) -> Unit,
    onEdit: () -> Unit,
    onDelete: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    var revealPw by remember(entry.id) { mutableStateOf(false) }
    val totp = remember(entry.totpSecret, tickSecs / 1L) {
        if (entry.totpSecret.isNotBlank()) NativeVault.computeTotp(entry.totpSecret, tickSecs) else null
    }

    androidx.compose.material3.Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = cs.surface,
        tonalElevation = 2.dp,
        shadowElevation = 2.dp,
        border = androidx.compose.foundation.BorderStroke(1.dp, cs.outlineVariant.copy(alpha = 0.55f))
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(9.dp)
        ) {
            if (accountNumber != null || entry.entryType == "passkey" || breachCount != null || hasIssue) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (accountNumber != null) {
                        Text(
                            text = "Account $accountNumber",
                            color = cs.primary,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(cs.primaryContainer.copy(alpha = 0.65f))
                                .padding(horizontal = 9.dp, vertical = 3.dp)
                        )
                    }
                    if (entry.entryType == "passkey") {
                        Text(
                            text = "Passkey",
                            color = cs.onSecondaryContainer,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier
                                .clip(CircleShape)
                                .background(cs.secondaryContainer)
                                .padding(horizontal = 9.dp, vertical = 3.dp)
                        )
                    }
                    Spacer(Modifier.weight(1f))
                    if (breachCount != null) VerdictChip("high_risk")
                    else if (hasIssue) VerdictChip("caution")
                }
            }

            if (entry.username.isNotBlank()) {
                CopyFieldRow(
                    label = "Email / username",
                    value = entry.username,
                    isSecret = false,
                    revealed = true,
                    onToggleReveal = null,
                    onCopy = { onCopy("Username", entry.username) }
                )
            }

            if (entry.entryType != "passkey" && entry.password.isNotEmpty()) {
                CopyFieldRow(
                    label = "Password",
                    value = entry.password,
                    isSecret = true,
                    revealed = revealPw,
                    onToggleReveal = { revealPw = !revealPw },
                    onCopy = { onCopy("Password", entry.password) }
                )
            }

            if (totp != null) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .background(cs.primaryContainer.copy(alpha = 0.45f))
                        .padding(horizontal = 14.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("2FA Code", color = cs.onSurfaceVariant, fontSize = 10.sp)
                        Text(
                            totp.code,
                            style = TextStyle(
                                color = cs.primary,
                                fontSize = 16.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                fontFeatureSettings = "tnum"
                            )
                        )
                    }
                    Text(
                        "${totp.remainingSecs}s",
                        style = TextStyle(color = cs.onSurfaceVariant, fontSize = 12.sp, fontFeatureSettings = "tnum")
                    )
                    IconButton(onClick = { onCopy("2FA Code", totp.code) }, modifier = Modifier.size(34.dp)) {
                        Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy 2FA", tint = cs.primary, modifier = Modifier.size(17.dp))
                    }
                }
            }

            if (breachCount != null) {
                Text("Appeared in $breachCount known breach(es). Change this password.", color = LfBrand.Danger, fontSize = 11.sp)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalAlignment = Alignment.CenterVertically
            ) {
                TextButton(
                    onClick = onEdit,
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(cs.surfaceContainerHigh)
                ) {
                    Text("Edit", color = cs.onSurface, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                }
                TextButton(
                    onClick = onDelete,
                    modifier = Modifier
                        .clip(CircleShape)
                        .background(LfBrand.Danger.copy(alpha = 0.1f))
                ) {
                    Icon(Icons.Rounded.DeleteOutline, contentDescription = null, tint = LfBrand.Danger, modifier = Modifier.size(15.dp))
                    Spacer(Modifier.width(4.dp))
                    Text("Delete", color = LfBrand.Danger, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                }
            }
        }
    }
}

@Composable
private fun CopyFieldRow(
    label: String,
    value: String,
    isSecret: Boolean,
    revealed: Boolean,
    onToggleReveal: (() -> Unit)?,
    onCopy: () -> Unit
) {
    val cs = MaterialTheme.colorScheme
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .background(cs.surfaceContainerHigh)
            .padding(start = 14.dp, end = 6.dp, top = 7.dp, bottom = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(label, color = cs.onSurfaceVariant, fontSize = 10.sp, fontWeight = FontWeight.Medium)
            Text(
                text = if (!isSecret || revealed) value else "•".repeat(value.length.coerceIn(8, 16)),
                color = cs.onSurface,
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
                fontFamily = if (isSecret) FontFamily.Monospace else FontFamily.Default,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (onToggleReveal != null) {
            IconButton(onClick = onToggleReveal, modifier = Modifier.size(34.dp)) {
                Icon(
                    if (revealed) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = "Show or hide",
                    tint = cs.onSurfaceVariant,
                    modifier = Modifier.size(17.dp)
                )
            }
        }
        IconButton(onClick = onCopy, modifier = Modifier.size(34.dp)) {
            Icon(Icons.Rounded.ContentCopy, contentDescription = "Copy $label", tint = cs.primary, modifier = Modifier.size(17.dp))
        }
    }
}

@Composable
private fun SelectiveCsvImportDialog(
    parsedEntries: List<VaultEntry>,
    onDismiss: () -> Unit,
    onImportSelected: (List<VaultEntry>) -> Unit
) {
    val cs = MaterialTheme.colorScheme
    val grouped = remember(parsedEntries) {
        parsedEntries.groupBy { groupKeyFor(it) }
            .map { (key, list) ->
                val display = when {
                    key.contains(".") && !key.startsWith("com.") && !key.startsWith("org.") && !key.startsWith("net.") -> key
                    else -> list.firstOrNull()?.title?.ifBlank { key } ?: key
                }
                AppGroup(key, display, list)
            }
            .sortedBy { it.displayName.lowercase() }
    }
    var search by remember { mutableStateOf("") }
    var selectedKeys by remember(grouped) { mutableStateOf(grouped.map { it.key }.toSet()) }

    val visible = remember(search, grouped) {
        val q = search.trim().lowercase()
        if (q.isEmpty()) grouped
        else grouped.filter { it.displayName.lowercase().contains(q) || it.key.contains(q) }
    }
    val selectedCount = remember(selectedKeys, grouped) {
        grouped.filter { selectedKeys.contains(it.key) }.sumOf { it.entries.size }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Select sites to import") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = search,
                    onValueChange = { search = it },
                    placeholder = { Text("Search sites...") },
                    leadingIcon = { Icon(Icons.Rounded.Search, null, Modifier.size(18.dp)) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    TextButton(onClick = { selectedKeys = grouped.map { it.key }.toSet() }) { Text("Select all", fontSize = 12.sp) }
                    TextButton(onClick = { selectedKeys = emptySet() }) { Text("Clear", fontSize = 12.sp) }
                }
                LazyColumn(
                    modifier = Modifier.fillMaxWidth().height(260.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    items(visible, key = { it.key }) { g ->
                        val checked = selectedKeys.contains(g.key)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(if (checked) cs.primaryContainer.copy(alpha = 0.5f) else cs.surfaceContainer)
                                .clickable {
                                    selectedKeys = if (checked) selectedKeys - g.key else selectedKeys + g.key
                                }
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            androidx.compose.material3.Checkbox(
                                checked = checked,
                                onCheckedChange = {
                                    selectedKeys = if (it) selectedKeys + g.key else selectedKeys - g.key
                                }
                            )
                            Column(modifier = Modifier.weight(1f)) {
                                Text(g.displayName, fontSize = 13.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("${g.entries.size} login${if (g.entries.size == 1) "" else "s"}", fontSize = 11.sp, color = cs.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = selectedCount > 0,
                onClick = {
                    val chosen = grouped.filter { selectedKeys.contains(it.key) }.flatMap { it.entries }
                    onImportSelected(chosen)
                }
            ) { Text("Import ($selectedCount)") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        }
    )
}

@Composable
private fun AddEntryDialog(
    isPasskey: Boolean,
    existing: VaultEntry? = null,
    vault: VaultManager,
    onDismiss: () -> Unit,
    onSave: (VaultEntry) -> Unit
) {
    var title by remember(existing?.id) { mutableStateOf(existing?.title.orEmpty()) }
    var url by remember(existing?.id) { mutableStateOf(existing?.url.orEmpty()) }
    var username by remember(existing?.id) { mutableStateOf(existing?.username.orEmpty()) }
    var password by remember(existing?.id) { mutableStateOf(existing?.password.orEmpty()) }
    var totp by remember(existing?.id) { mutableStateOf(existing?.totpSecret.orEmpty()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                when {
                    existing != null -> "Edit ${if (isPasskey) "Passkey" else "Login"}"
                    isPasskey -> "New Passkey Record"
                    else -> "Add Login"
                }
            )
        },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = title, onValueChange = { title = it }, label = { Text("Site or app name") }, singleLine = true)
                OutlinedTextField(value = url, onValueChange = { url = it }, label = { Text(if (isPasskey) "Domain (e.g. github.com)" else "URL (optional)") }, singleLine = true)
                OutlinedTextField(value = username, onValueChange = { username = it }, label = { Text("Username / email") }, singleLine = true)
                if (!isPasskey) {
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("Password") },
                        singleLine = true,
                        trailingIcon = {
                            IconButton(onClick = { password = NativeVault.generatePassword(18, true, true, true, true) }) {
                                Icon(Icons.Rounded.AutoAwesome, contentDescription = "Generate")
                            }
                        }
                    )
                    OutlinedTextField(value = totp, onValueChange = { totp = it }, label = { Text("2FA TOTP Secret (optional Base32)") }, singleLine = true)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = {
                val safeTitle = title.trim().ifBlank { url.trim().ifBlank { "Untitled" } }
                val entry = if (existing != null) {
                    existing.copy(
                        title = safeTitle,
                        url = url.trim(),
                        username = username.trim(),
                        password = password,
                        totpSecret = totp.trim()
                    )
                } else if (isPasskey) {
                    vault.createPasskeyEntry(url.trim().ifBlank { safeTitle }, username.trim(), safeTitle)
                } else {
                    VaultEntry(
                        id = UUID.randomUUID().toString(),
                        title = safeTitle,
                        url = url.trim(),
                        username = username.trim(),
                        password = password,
                        totpSecret = totp.trim()
                    )
                }
                onSave(entry)
            }) { Text(if (existing != null) "Update" else "Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}

@Composable
private fun GeneratorDialog(
    onDismiss: () -> Unit,
    onCopy: (String) -> Unit
) {
    var length by remember { mutableFloatStateOf(18f) }
    var useSymbols by remember { mutableStateOf(true) }
    var passphraseMode by remember { mutableStateOf(false) }
    var generated by remember { mutableStateOf(NativeVault.generatePassword(18, true, true, true, true)) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Password Generator") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(generated, fontFamily = FontFamily.Monospace, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = !passphraseMode, onClick = {
                        passphraseMode = false
                        generated = NativeVault.generatePassword(length.toInt(), true, true, true, useSymbols)
                    }, label = { Text("Random") })
                    FilterChip(selected = passphraseMode, onClick = {
                        passphraseMode = true
                        generated = NativeVault.generatePassphrase(4, "-")
                    }, label = { Text("Passphrase") })
                }
                if (!passphraseMode) {
                    Text("Length: ${length.toInt()}", fontSize = 12.sp)
                    Slider(value = length, onValueChange = {
                        length = it
                        generated = NativeVault.generatePassword(it.toInt(), true, true, true, useSymbols)
                    }, valueRange = 10f..32f)
                    FilterChip(selected = useSymbols, onClick = {
                        useSymbols = !useSymbols
                        generated = NativeVault.generatePassword(length.toInt(), true, true, true, useSymbols)
                    }, label = { Text("Include symbols") })
                }
                TextButton(onClick = {
                    generated = if (passphraseMode) NativeVault.generatePassphrase(4, "-")
                    else NativeVault.generatePassword(length.toInt(), true, true, true, useSymbols)
                }) { Text("Regenerate") }
            }
        },
        confirmButton = { TextButton(onClick = { onCopy(generated) }) { Text("Copy") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}
