package com.lazyflow.security.realtime

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.data.SecurityStore
import com.lazyflow.security.ui.components.LazyFlowLogo
import com.lazyflow.security.ui.components.SpringPillButton
import com.lazyflow.security.ui.components.SpringTonalButton
import com.lazyflow.security.ui.components.VerdictChip
import com.lazyflow.security.ui.theme.LazyFlowTheme
import com.lazyflow.security.ui.theme.LfBrand

/**
 * Pre-open Link Guard (ACTION_VIEW for http/https).
 * Scans a clicked link in Rust BEFORE any browser connects or leaks your IP!
 * Clean links immediately forward straight to your browser.
 */
class LinkGuardActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uri: Uri? = intent?.data
        val rawUrl = uri?.toString().orEmpty()
        val store = SecurityStore(applicationContext)

        if (rawUrl.isBlank()) {
            finish()
            return
        }

        val verdict = NativeEngine.checkUrl(rawUrl)
        val host = uri?.host.orEmpty()
        val nsfwHit = if (store.isNsfwBlockEnabled()) NativeEngine.checkNsfwHost(host) else null

        if (!verdict.isRisky && nsfwHit == null) {
            forwardToBrowser(uri)
            finish()
            return
        }

        val label = if (verdict.isRisky) verdict.threatType else "NSFW / Adult Content"
        val level = if (verdict.isRisky) verdict.level else "caution"
        store.logEvent("Link Guard blocked: $label", "$rawUrl (stopped before opening)", level)

        setContent {
            val themeMode = remember { store.getThemeMode() }
            LazyFlowTheme(themeMode = themeMode) {
                val cs = MaterialTheme.colorScheme
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(cs.background)
                        .padding(24.dp),
                    verticalArrangement = Arrangement.Center
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(LfBrand.RadiusHero))
                            .background(cs.surface)
                            .padding(22.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        LazyFlowLogo(size = 44.dp)
                        VerdictChip(level)
                        Text("Blocked before connecting", style = MaterialTheme.typography.titleLarge, color = cs.onSurface)
                        Text(
                            "$label — stopped BEFORE your browser loaded the page so your IP and data were not exposed.",
                            color = cs.onSurfaceVariant,
                            fontSize = 14.sp
                        )
                        Text(rawUrl, color = cs.onSurface, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                            SpringPillButton(
                                text = "Stay safe (Close)",
                                onClick = { finish() },
                                modifier = Modifier.weight(1f)
                            )
                            SpringTonalButton(
                                text = "Open anyway",
                                onClick = { forwardToBrowser(uri); finish() }
                            )
                        }
                    }
                }
            }
        }
    }

    private fun forwardToBrowser(uri: Uri?) {
        if (uri == null) return
        val viewIntent = Intent(Intent.ACTION_VIEW, uri).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
        }
        val candidates = packageManager.queryIntentActivities(viewIntent, 0)
            .map { it.activityInfo.packageName }
            .filter { it != packageName }
        val target = candidates.firstOrNull { it.contains("chrome") || it.contains("brave") || it.contains("firefox") }
            ?: candidates.firstOrNull()
        if (target != null) {
            viewIntent.setPackage(target)
            runCatching { startActivity(viewIntent) }
        }
    }
}
