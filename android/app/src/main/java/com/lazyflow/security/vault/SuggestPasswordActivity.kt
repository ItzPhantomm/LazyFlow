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
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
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
 * Clean, minimal Material 3 Expressive "Strong password" sheet.
 * - Calm neutral surface with generous spacing (no loud green blocks hanging around).
 * - Single Symbols toggle + compact length stepper (10..32).
 * - Subtle hairline primary progress bar under the password showing length strength.
 * - Copy (Android 13+ EXTRA_IS_SENSITIVE) + Regenerate + Use password (fills Password & Confirm).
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
        window.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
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

                val strengthTarget = remember(length, includeSymbols) {
                    val base = (length - 8) / 22f
                    val bonus = if (includeSymbols) 0.12f else 0f
                    (base + bonus).coerceIn(0.2f, 1f)
                }
                val strengthBar by animateFloatAsState(
                    targetValue = strengthTarget,
                    animationSpec = spring(stiffness = 300f),
                    label = "lengthBar"
                )
                val strengthText = when {
                    length < 12 -> "Fair"
                    length < 16 -> "Good"
                    length < 22 -> "Strong"
                    else -> "Very strong"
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
                        setTextViewText(R.id.af_subtitle, "$length characters")
                    }
                    val dataset = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        val pres = android.service.autofill.Presentations.Builder()
                            .setMenuPresentation(presentation)
                            .build()
                        Dataset.Builder(pres).apply {
                            passIds.forEach { pid ->
                                setField(
                                    pid,
                                    android.service.autofill.Field.Builder()
                                        .setValue(AutofillValue.forText(password))
                                        .build()
                                )
                            }
                        }.build()
                    } else {
                        @Suppress("DEPRECATION")
                        Dataset.Builder(presentation).apply {
                            passIds.forEach { pid -> setValue(pid, AutofillValue.forText(password)) }
                        }.build()
                    }
                    val resultIntent = Intent().apply {
                        putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
                    }
                    setResult(Activity.RESULT_OK, resultIntent)
                    finish()
                }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Color(0x70000000))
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
                        shape = RoundedCornerShape(topStart = 30.dp, topEnd = 30.dp),
                        color = cs.surface,
                        tonalElevation = 4.dp
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 22.dp, vertical = 18.dp),
                            verticalArrangement = Arrangement.spacedBy(16.dp)
                        ) {
                            Box(
                                modifier = Modifier
                                    .align(Alignment.CenterHorizontally)
                                    .width(36.dp)
                                    .height(4.dp)
                                    .clip(CircleShape)
                                    .background(cs.outlineVariant)
                            )

                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                LazyFlowLogo(size = 26.dp)
                                Spacer(Modifier.width(12.dp))
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        "Strong password",
                                        color = cs.onSurface,
                                        fontSize = 18.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        letterSpacing = (-0.2).sp
                                    )
                                    if (domain.isNotBlank()) {
                                        Text(
                                            domain,
                                            color = cs.onSurfaceVariant,
                                            fontSize = 12.sp,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                            }

                            // Clean options row: single Symbols toggle + compact length stepper
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                FilterChip(
                                    selected = includeSymbols,
                                    onClick = { regenerate(symbols = !includeSymbols) },
                                    label = {
                                        Text(
                                            if (includeSymbols) "Symbols included" else "Symbols off",
                                            fontSize = 12.sp
                                        )
                                    }
                                )
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier
                                        .clip(CircleShape)
                                        .background(cs.surfaceVariant.copy(alpha = 0.55f))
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

                            // Clean neutral password card with a subtle theme-matched hairline meter
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(18.dp))
                                    .background(cs.surfaceVariant.copy(alpha = 0.45f))
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(start = 16.dp, end = 6.dp, top = 8.dp, bottom = 6.dp),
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
                                            contentDescription = "New password",
                                            tint = cs.onSurfaceVariant,
                                            modifier = Modifier.size(20.dp)
                                        )
                                    }
                                    IconButton(onClick = {
                                        vault.copySensitive("Strong password", password)
                                        copied = true
                                    }) {
                                        Icon(
                                            if (copied) Icons.Rounded.Check else Icons.Rounded.ContentCopy,
                                            contentDescription = "Copy",
                                            tint = cs.primary,
                                            modifier = Modifier.size(20.dp)
                                        )
                                    }
                                }
                                // Subtle 2.5dp theme-matched strength hairline
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .height(2.5.dp)
                                        .background(cs.outlineVariant.copy(alpha = 0.4f))
                                ) {
                                    Box(
                                        modifier = Modifier
                                            .fillMaxWidth(strengthBar)
                                            .height(2.5.dp)
                                            .background(cs.primary)
                                    )
                                }
                            }

                            Text(
                                text = "$strengthText · $length characters" + if (copied) " · Copied" else "",
                                color = cs.onSurfaceVariant,
                                fontSize = 12.sp
                            )

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(10.dp)
                            ) {
                                SpringTonalButton(
                                    text = "Cancel",
                                    onClick = {
                                        setResult(Activity.RESULT_CANCELED)
                                        finish()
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
