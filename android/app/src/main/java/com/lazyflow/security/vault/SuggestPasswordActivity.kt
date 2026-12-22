package com.lazyflow.security.vault

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.compose.setContent
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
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
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Remove
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.fragment.app.FragmentActivity
import com.lazyflow.security.R
import com.lazyflow.security.core.NativeVault
import com.lazyflow.security.data.SecurityStore
import com.lazyflow.security.ui.components.LazyFlowLogo
import com.lazyflow.security.ui.components.SpringPillButton
import com.lazyflow.security.ui.components.SpringTonalButton
import com.lazyflow.security.ui.theme.LazyFlowTheme

/**
 * Interactive Chrome/Google-style "Strong Password" bottom sheet launched from Autofill.
 * - Upper toggle to include/exclude symbols + length stepper (10..32).
 * - Live animated strength/length meter directly BEHIND the generated password text.
 * - Copy button (Android 13+ EXTRA_IS_SENSITIVE + 30s auto-clear) + Regenerate button.
 * - "Use password" fills ALL password fields (New Password + Confirm Password) via EXTRA_AUTHENTICATION_RESULT.
 */
class SuggestPasswordActivity : FragmentActivity() {
    companion object {
        const val EXTRA_PASS_IDS = "extra_pass_ids"
        const val EXTRA_DOMAIN = "extra_domain"
    }

    @Suppress("DEPRECATION")
    private fun extractAutofillIds(): ArrayList<AutofillId> {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(EXTRA_PASS_IDS, AutofillId::class.java) ?: arrayListOf()
        } else {
            intent.getParcelableArrayListExtra(EXTRA_PASS_IDS) ?: arrayListOf()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val passIds = extractAutofillIds()
        val domain = intent.getStringExtra(EXTRA_DOMAIN).orEmpty()
        val store = SecurityStore(applicationContext)
        val vault = VaultManager(applicationContext)

        setContent {
            val themeMode = remember { store.getThemeMode() }
            LazyFlowTheme(themeMode = themeMode) {
                val cs = MaterialTheme.colorScheme
                var includeSymbols by remember { mutableStateOf(true) }
                var length by remember { mutableIntStateOf(18) }
                var password by remember {
                    mutableStateOf(NativeVault.generatePassword(18, true, true, true, true))
                }
                var copied by remember { mutableStateOf(false) }

                fun regenerate(newLen: Int = length, symbols: Boolean = includeSymbols) {
                    length = newLen.coerceIn(10, 32)
                    includeSymbols = symbols
                    copied = false
                    password = NativeVault.generatePassword(length, true, true, true, symbols)
                }

                // Strength meter driven by length & symbol diversity (0f..1f)
                val targetStrength = remember(length, includeSymbols) {
                    val base = (length - 8) / 20f
                    val bonus = if (includeSymbols) 0.14f else 0f
                    (base + bonus).coerceIn(0.18f, 1f)
                }
                val strengthProgress by animateFloatAsState(
                    targetValue = targetStrength,
                    animationSpec = spring(stiffness = 280f),
                    label = "strengthBar"
                )
                val strengthColor by animateColorAsState(
                    targetValue = when {
                        length < 12 -> Color(0xFFDC2626)
                        length < 15 -> Color(0xFFD97706)
                        length < 20 -> Color(0xFF16A34A)
                        else -> Color(0xFF059669)
                    },
                    label = "strengthColor"
                )
                val strengthLabel = when {
                    length < 12 -> "Fair · $length chars"
                    length < 15 -> "Good · $length chars"
                    length < 20 -> "Strong · $length chars"
                    else -> "Very strong · $length chars"
                }

                fun acceptAndFill() {
                    if (passIds.isEmpty()) {
                        vault.copySensitive("Strong password", password)
                        setResult(Activity.RESULT_CANCELED)
                        finish()
                        return
                    }
                    val presentation = RemoteViews(packageName, R.layout.autofill_item).apply {
                        setTextViewText(R.id.af_title, "Strong password")
                        setTextViewText(R.id.af_subtitle, strengthLabel)
                    }
                    val dsBuilder = Dataset.Builder(presentation)
                    passIds.forEach { pid ->
                        dsBuilder.setValue(pid, AutofillValue.forText(password))
                    }
                    val resultIntent = Intent().apply {
                        putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dsBuilder.build())
                    }
                    setResult(Activity.RESULT_OK, resultIntent)
                    finish()
                }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0x88000000))
                        .clickable {
                            setResult(Activity.RESULT_CANCELED)
                            finish()
                        },
                    contentAlignment = Alignment.BottomCenter
                ) {
                    Surface(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = false) {},
                        shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
                        color = cs.surface,
                        tonalElevation = 6.dp
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 20.dp, vertical = 18.dp),
                            verticalArrangement = Arrangement.spacedBy(14.dp)
                        ) {
                            // Drag pill
                            Box(
                                modifier = Modifier
                                    .align(Alignment.CenterHorizontally)
                                    .width(36.dp)
                                    .height(4.dp)
                                    .clip(CircleShape)
                                    .background(cs.outlineVariant)
                            )

                            // Header
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                LazyFlowLogo(size = 28.dp)
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        "Strong password",
                                        color = cs.onSurface,
                                        fontSize = 18.sp,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    Text(
                                        if (domain.isNotBlank()) domain else "Fills password & confirm automatically",
                                        color = cs.onSurfaceVariant,
                                        fontSize = 12.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                Text(
                                    strengthLabel,
                                    color = strengthColor,
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.SemiBold
                                )
                            }

                            // Upper controls: Include / Exclude Symbols + Length stepper
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    FilterChip(
                                        selected = includeSymbols,
                                        onClick = { regenerate(symbols = true) },
                                        label = { Text("Symbols", fontSize = 12.sp) }
                                    )
                                    FilterChip(
                                        selected = !includeSymbols,
                                        onClick = { regenerate(symbols = false) },
                                        label = { Text("No symbols", fontSize = 12.sp) }
                                    )
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier
                                        .clip(CircleShape)
                                        .background(cs.surfaceVariant.copy(alpha = 0.65f))
                                ) {
                                    IconButton(
                                        onClick = { regenerate(newLen = length - 2) },
                                        modifier = Modifier.size(34.dp)
                                    ) {
                                        Icon(Icons.Rounded.Remove, "Shorter", Modifier.size(16.dp))
                                    }
                                    Text(
                                        "$length",
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        fontFamily = FontFamily.Monospace,
                                        color = cs.onSurface
                                    )
                                    IconButton(
                                        onClick = { regenerate(newLen = length + 2) },
                                        modifier = Modifier.size(34.dp)
                                    ) {
                                        Icon(Icons.Rounded.Add, "Longer", Modifier.size(16.dp))
                                    }
                                }
                            }

                            // Password container with LIVE animated strength meter BEHIND the password
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(62.dp)
                                    .clip(RoundedCornerShape(18.dp))
                                    .background(cs.surfaceVariant.copy(alpha = 0.5f))
                            ) {
                                // Animated background strength bar behind password text
                                Box(
                                    modifier = Modifier
                                        .fillMaxHeight()
                                        .fillMaxWidth(strengthProgress)
                                        .background(strengthColor.copy(alpha = 0.18f))
                                )
                                // Crisp thin indicator along bottom edge
                                Box(
                                    modifier = Modifier
                                        .align(Alignment.BottomStart)
                                        .height(3.dp)
                                        .fillMaxWidth(strengthProgress)
                                        .background(strengthColor)
                                )
                                Row(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(start = 16.dp, end = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = password,
                                        color = cs.onSurface,
                                        fontSize = 15.sp,
                                        fontWeight = FontWeight.Medium,
                                        fontFamily = FontFamily.Monospace,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    IconButton(onClick = { regenerate() }) {
                                        Icon(
                                            Icons.Rounded.Refresh,
                                            contentDescription = "Generate another",
                                            tint = cs.onSurfaceVariant
                                        )
                                    }
                                    IconButton(onClick = {
                                        vault.copySensitive("Strong password", password)
                                        copied = true
                                    }) {
                                        Icon(
                                            if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                            contentDescription = "Copy password",
                                            tint = if (copied) strengthColor else cs.primary
                                        )
                                    }
                                }
                            }

                            // Primary actions
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                SpringTonalButton(
                                    text = if (copied) "Copied" else "Copy",
                                    onClick = {
                                        vault.copySensitive("Strong password", password)
                                        copied = true
                                    }
                                )
                                SpringPillButton(
                                    text = "Use password",
                                    modifier = Modifier.weight(1f),
                                    onClick = ::acceptAndFill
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
