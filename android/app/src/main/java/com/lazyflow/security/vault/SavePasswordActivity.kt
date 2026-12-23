package com.lazyflow.security.vault

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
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
import com.lazyflow.security.core.VaultEntry
import com.lazyflow.security.data.SecurityStore
import com.lazyflow.security.ui.components.LazyFlowLogo
import com.lazyflow.security.ui.components.SpringPillButton
import com.lazyflow.security.ui.components.SpringTonalButton
import com.lazyflow.security.ui.theme.LazyFlowTheme
import java.util.UUID

/**
 * Clean, minimal Material 3 Expressive "Save password?" bottom sheet.
 * - Shows email/username and password cleanly with a reveal eye icon.
 * - Dedicated "Suggest a strong password" button BELOW the password field.
 * - Subtle "Save as passkey" action for biometric/pattern-protected passkeys.
 */
class SavePasswordActivity : FragmentActivity() {
    companion object {
        const val EXTRA_TITLE = "extra_title"
        const val EXTRA_URL = "extra_url"
        const val EXTRA_PKG = "extra_pkg"
        const val EXTRA_USER = "extra_user"
        const val EXTRA_PASS = "extra_pass"
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
        val initTitle = intent.getStringExtra(EXTRA_TITLE).orEmpty()
        val initUrl = intent.getStringExtra(EXTRA_URL).orEmpty()
        val initPkg = intent.getStringExtra(EXTRA_PKG).orEmpty()
        val initUser = intent.getStringExtra(EXTRA_USER).orEmpty()
        val initPass = intent.getStringExtra(EXTRA_PASS).orEmpty()

        val store = SecurityStore(applicationContext)
        val vault = VaultManager(applicationContext)

        setContent {
            val themeMode = remember { store.getThemeMode() }
            LazyFlowTheme(themeMode = themeMode) {
                val cs = MaterialTheme.colorScheme
                var username by remember { mutableStateOf(initUser) }
                var password by remember { mutableStateOf(initPass) }
                var reveal by remember { mutableStateOf(false) }
                var saveAsPasskey by remember { mutableStateOf(false) }

                val siteTitle = initTitle.ifBlank { "Saved Login" }
                val domainLabel = initUrl.removePrefix("https://").removePrefix("http://").substringBefore("/")

                fun commitSave() {
                    val entry = if (saveAsPasskey) {
                        val rp = domainLabel.ifBlank { siteTitle }
                        vault.createPasskeyEntry(rp, username.trim(), siteTitle)
                    } else {
                        VaultEntry(
                            id = UUID.randomUUID().toString(),
                            title = siteTitle,
                            url = initUrl.trim(),
                            packageName = initPkg.trim(),
                            username = username.trim(),
                            password = password,
                            entryType = "password"
                        )
                    }
                    if (VaultManager.isUnlocked()) {
                        vault.saveAutofillEntryNow(entry)
                    } else {
                        vault.queuePendingAutofillEntry(entry)
                    }
                    store.logEvent(
                        if (saveAsPasskey) "Saved passkey: ${entry.title}" else "Saved login: ${entry.title}",
                        entry.username.ifBlank { entry.url },
                        "clean"
                    )
                    finish()
                }

                fun handleSave() {
                    if (saveAsPasskey) {
                        val promptInfo = BiometricPrompt.PromptInfo.Builder()
                            .setTitle("Confirm Passkey Save")
                            .setSubtitle("Verify fingerprint, face, pattern, or PIN")
                            .setAllowedAuthenticators(
                                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                                    BiometricManager.Authenticators.BIOMETRIC_WEAK or
                                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
                            )
                            .build()
                        val prompt = BiometricPrompt(
                            this@SavePasswordActivity,
                            ContextCompat.getMainExecutor(this@SavePasswordActivity),
                            object : BiometricPrompt.AuthenticationCallback() {
                                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                                    commitSave()
                                }
                            }
                        )
                        runCatching { prompt.authenticate(promptInfo) }.onFailure { commitSave() }
                    } else {
                        commitSave()
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0x70000000))
                        .clickable { finish() },
                    contentAlignment = Alignment.BottomCenter
                ) {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = false) {},
                        shape = RoundedCornerShape(topStart = 30.dp, topEnd = 30.dp),
                        color = cs.surface,
                        tonalElevation = 4.dp
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 22.dp, vertical = 18.dp),
                            verticalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .align(Alignment.CenterHorizontally)
                                    .width(36.dp)
                                    .height(4.dp)
                                    .clip(CircleShape)
                                    .background(cs.outlineVariant)
                            )

                            Row(verticalAlignment = Alignment.CenterVertically) {
                                LazyFlowLogo(size = 26.dp)
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        if (saveAsPasskey) "Save passkey?" else "Save password?",
                                        color = cs.onSurface,
                                        fontSize = 18.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        letterSpacing = (-0.2).sp
                                    )
                                    if (domainLabel.isNotBlank()) {
                                        Text(
                                            domainLabel,
                                            color = cs.onSurfaceVariant,
                                            fontSize = 12.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }

                            OutlinedTextField(
                                value = username,
                                onValueChange = { username = it },
                                label = { Text("Email or username") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(16.dp),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = cs.primary,
                                    unfocusedBorderColor = cs.outlineVariant
                                )
                            )

                            if (!saveAsPasskey) {
                                OutlinedTextField(
                                    value = password,
                                    onValueChange = { password = it },
                                    label = { Text("Password") },
                                    singleLine = true,
                                    textStyle = MaterialTheme.typography.bodyLarge.copy(fontFamily = FontFamily.Monospace),
                                    visualTransformation = if (reveal) VisualTransformation.None else PasswordVisualTransformation(),
                                    trailingIcon = {
                                        IconButton(onClick = { reveal = !reveal }) {
                                            Icon(
                                                if (reveal) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                                contentDescription = "Show or hide password"
                                            )
                                        }
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(16.dp),
                                    colors = OutlinedTextFieldDefaults.colors(
                                        focusedBorderColor = cs.primary,
                                        unfocusedBorderColor = cs.outlineVariant
                                    )
                                )
                            } else {
                                Text(
                                    "Protected by fingerprint, face, pattern, or PIN inside your LazyFlow vault.",
                                    color = cs.onSurfaceVariant,
                                    fontSize = 12.sp
                                )
                            }

                            // Dedicated action row BELOW the password field (clean, uncluttered)
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                if (!saveAsPasskey) {
                                    TextButton(onClick = {
                                        password = NativeVault.generatePassword(18, true, true, true, true)
                                        reveal = true
                                    }) {
                                        Icon(
                                            Icons.Rounded.AutoAwesome,
                                            contentDescription = null,
                                            modifier = Modifier.size(16.dp)
                                        )
                                        Spacer(Modifier.width(6.dp))
                                        Text("Suggest strong password", fontSize = 12.sp)
                                    }
                                } else {
                                    Spacer(Modifier.width(1.dp))
                                }

                                TextButton(onClick = { saveAsPasskey = !saveAsPasskey }) {
                                    Icon(
                                        Icons.Rounded.Key,
                                        contentDescription = null,
                                        modifier = Modifier.size(16.dp)
                                    )
                                    Spacer(Modifier.width(6.dp))
                                    Text(
                                        if (saveAsPasskey) "Use password" else "Save as passkey",
                                        fontSize = 12.sp
                                    )
                                }
                            }

                            Row(
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                SpringTonalButton(text = "Not now", onClick = { finish() })
                                SpringPillButton(
                                    text = "Save",
                                    modifier = Modifier.weight(1f),
                                    onClick = ::handleSave
                                )
                            }
                            Spacer(Modifier.height(4.dp))
                        }
                    }
                }
            }
        }
    }
}
