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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AutoAwesome
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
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
import com.lazyflow.security.ui.theme.LfBrand
import java.util.UUID

/**
 * Chrome / Google Password Manager–style editable "Save password?" bottom sheet.
 * Lets the user customize Title, Username/Email, Password (with reveal & regenerate),
 * and choose between saving as a Password or a Biometric-protected Passkey record.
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
                var title by remember { mutableStateOf(initTitle.ifBlank { "Saved Login" }) }
                var username by remember { mutableStateOf(initUser) }
                var password by remember { mutableStateOf(initPass) }
                var reveal by remember { mutableStateOf(false) }
                var saveAsPasskey by remember { mutableStateOf(false) }
                var noteText by remember { mutableStateOf("") }

                fun commitSave() {
                    val entry = if (saveAsPasskey) {
                        val rp = initUrl.removePrefix("https://").removePrefix("http://").substringBefore("/").ifBlank { title }
                        vault.createPasskeyEntry(rp, username.trim(), title.trim())
                    } else {
                        VaultEntry(
                            id = UUID.randomUUID().toString(),
                            title = title.trim().ifBlank { "Saved Login" },
                            url = initUrl.trim(),
                            packageName = initPkg.trim(),
                            username = username.trim(),
                            password = password,
                            notes = noteText.trim(),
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

                fun saveWithOptionalBiometric() {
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
                        .background(Color(0x99000000))
                        .clickable { finish() },
                    contentAlignment = Alignment.BottomCenter
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = false) {}
                            .clip(RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp))
                            .background(cs.surface)
                            .padding(horizontal = 20.dp, vertical = 22.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        // Top handle & header
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            LazyFlowLogo(size = 30.dp)
                            Spacer(Modifier.width(12.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    if (saveAsPasskey) "Save passkey to LazyFlow?" else "Save password to LazyFlow?",
                                    color = cs.onSurface,
                                    fontSize = 17.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                                if (initUrl.isNotBlank()) {
                                    Text(initUrl, color = cs.onSurfaceVariant, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
                                }
                            }
                        }

                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(
                                selected = !saveAsPasskey,
                                onClick = { saveAsPasskey = false },
                                leadingIcon = { Icon(Icons.Rounded.Password, null, Modifier.size(16.dp)) },
                                label = { Text("Password", fontSize = 12.sp) }
                            )
                            FilterChip(
                                selected = saveAsPasskey,
                                onClick = { saveAsPasskey = true },
                                leadingIcon = { Icon(Icons.Rounded.Key, null, Modifier.size(16.dp)) },
                                label = { Text("Passkey", fontSize = 12.sp) }
                            )
                        }

                        OutlinedTextField(
                            value = title,
                            onValueChange = { title = it },
                            label = { Text("Site or app name") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(LfBrand.RadiusInner),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = cs.primary,
                                unfocusedBorderColor = cs.outline
                            )
                        )
                        OutlinedTextField(
                            value = username,
                            onValueChange = { username = it },
                            label = { Text("Username or email") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(LfBrand.RadiusInner),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = cs.primary,
                                unfocusedBorderColor = cs.outline
                            )
                        )
                        if (!saveAsPasskey) {
                            OutlinedTextField(
                                value = password,
                                onValueChange = { password = it },
                                label = { Text("Password") },
                                singleLine = true,
                                visualTransformation = if (reveal) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    Row {
                                        IconButton(onClick = { password = NativeVault.generatePassword(18, true, true, true, true) }) {
                                            Icon(Icons.Rounded.AutoAwesome, contentDescription = "Generate strong password")
                                        }
                                        IconButton(onClick = { reveal = !reveal }) {
                                            Icon(if (reveal) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, contentDescription = "Toggle password")
                                        }
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(LfBrand.RadiusInner),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedBorderColor = cs.primary,
                                    unfocusedBorderColor = cs.outline
                                )
                            )
                        } else {
                            Text(
                                "Passkeys will prompt for fingerprint, face, pattern, or PIN to save securely inside your encrypted LazyFlow vault.",
                                color = cs.onSurfaceVariant,
                                fontSize = 12.sp
                            )
                        }

                        Spacer(Modifier.height(4.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                            SpringTonalButton(text = "Not now", onClick = { finish() })
                            SpringPillButton(
                                text = if (saveAsPasskey) "Save passkey" else "Save",
                                modifier = Modifier.weight(1f),
                                onClick = ::saveWithOptionalBiometric
                            )
                        }
                    }
                }
            }
        }
    }
}
