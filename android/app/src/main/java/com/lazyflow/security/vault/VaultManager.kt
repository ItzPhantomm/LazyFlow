package com.lazyflow.security.vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.lazyflow.security.core.NativeVault
import com.lazyflow.security.core.VaultEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyStore
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Zero-knowledge vault manager compatible with Android 8.0 through Android 15 (tested for Android 13+).
 * - Stores encrypted `vault.lfv` sealed by Rust Argon2id + XChaCha20-Poly1305.
 * - Optional Android Keystore-wrapped master passphrase for BiometricPrompt quick unlock.
 * - Sensitive clipboard copy (`EXTRA_IS_SENSITIVE` on Android 13+) with 30s auto-clear.
 * - Chrome / Google Password Manager / Bitwarden CSV importer & encrypted `.lfvault` backup.
 */
class VaultManager(private val context: Context) {
    companion object {
        private const val KEY_ALIAS = "lazyflow_vault_bio_key"
        private const val PREFS_NAME = "lazyflow_vault_meta"
        private const val FILE_NAME = "vault.lfv"

        // In-memory unlocked session shared with LazyFlowAutofillService while unlocked.
        @Volatile var cachedEntries: List<VaultEntry>? = null
        @Volatile private var activePassphrase: String? = null
        @Volatile var lastUnlockMs: Long = 0L

        fun lockSession() {
            cachedEntries = null
            activePassphrase = null
        }

        fun isUnlocked(): Boolean = cachedEntries != null && activePassphrase != null
    }

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val vaultFile: File = File(context.filesDir, FILE_NAME)
    private val mainHandler = Handler(Looper.getMainLooper())

    fun hasVault(): Boolean = vaultFile.exists() && vaultFile.length() > 40L

    fun isBiometricEnabled(): Boolean = prefs.getBoolean("bio_enabled", false) && hasWrappedPassphrase()

    fun isScreenshotBlocked(): Boolean = prefs.getBoolean("block_screenshots", true)
    fun setScreenshotBlocked(blocked: Boolean) = prefs.edit().putBoolean("block_screenshots", blocked).apply()

    fun isFaviconFetchEnabled(): Boolean = prefs.getBoolean("fetch_favicons", false)
    fun setFaviconFetchEnabled(enabled: Boolean) = prefs.edit().putBoolean("fetch_favicons", enabled).apply()

    fun getAutoLockSeconds(): Int = prefs.getInt("auto_lock_secs", 60)
    fun setAutoLockSeconds(secs: Int) = prefs.edit().putInt("auto_lock_secs", secs).apply()

    private val iconCacheDir: File = File(context.filesDir, "vault_icons").apply { mkdirs() }

    /**
     * Permanently erases all Vault data on this device: encrypted vault file, pending autofill
     * queue, wrapped biometric key, cached favicons, and in-memory unlocked session.
     */
    fun eraseAllVaultData() {
        lockSession()
        runCatching { if (vaultFile.exists()) vaultFile.delete() }
        runCatching { File(context.filesDir, "$FILE_NAME.tmp").delete() }
        runCatching { iconCacheDir.listFiles()?.forEach { it.delete() } }
        prefs.edit().clear().apply()
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        }
    }

    /**
     * Returns an offline-cached favicon Bitmap for `domain` if already stored on disk.
     * When `isFaviconFetchEnabled()` is true and not cached yet, fetches once over HTTPS
     * and stores it permanently in private app storage so future loads work 100% offline.
     */
    suspend fun loadOrCacheFavicon(domain: String, allowNetwork: Boolean): android.graphics.Bitmap? =
        withContext(Dispatchers.IO) {
            val clean = domain.trim().lowercase().removePrefix("www.")
                .filter { it.isLetterOrDigit() || it == '.' || it == '-' }
            if (clean.isBlank() || !clean.contains('.')) return@withContext null
            val cachedFile = File(iconCacheDir, "$clean.png")
            if (cachedFile.exists() && cachedFile.length() > 100L) {
                return@withContext runCatching {
                    android.graphics.BitmapFactory.decodeFile(cachedFile.absolutePath)
                }.getOrNull()
            }
            if (!allowNetwork || !isFaviconFetchEnabled()) return@withContext null
            val bytes = runCatching {
                val url = URL("https://www.google.com/s2/favicons?sz=128&domain=$clean")
                val conn = (url.openConnection() as HttpURLConnection).apply {
                    connectTimeout = 4500
                    readTimeout = 4500
                    instanceFollowRedirects = true
                    setRequestProperty("User-Agent", "LazyFlow-Vault/2.5")
                }
                try {
                    if (conn.responseCode in 200..299) {
                        conn.inputStream.use { it.readBytes() }
                    } else null
                } finally {
                    conn.disconnect()
                }
            }.getOrNull() ?: return@withContext null
            if (bytes.size < 100 || bytes.size > 512 * 1024) return@withContext null
            val bmp = runCatching {
                android.graphics.BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
            }.getOrNull() ?: return@withContext null
            runCatching {
                java.io.FileOutputStream(cachedFile).use { out ->
                    bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 92, out)
                }
            }
            bmp
        }

    fun checkAutoLockExpired() {
        val secs = getAutoLockSeconds()
        if (secs > 0 && isUnlocked() && (System.currentTimeMillis() - lastUnlockMs) > secs * 1000L) {
            lockSession()
        }
    }

    suspend fun createVault(masterPassphrase: String, enableBiometric: Boolean): Result<List<VaultEntry>> =
        withContext(Dispatchers.IO) {
            val empty = emptyList<VaultEntry>()
            val sealed = NativeVault.sealVault(empty, masterPassphrase)
            sealed.map { bytes ->
                writeAtomic(bytes)
                cachedEntries = empty
                activePassphrase = masterPassphrase
                lastUnlockMs = System.currentTimeMillis()
                if (enableBiometric) saveWrappedPassphrase(masterPassphrase)
                empty
            }
        }

    suspend fun unlockWithPassphrase(masterPassphrase: String): Result<List<VaultEntry>> =
        withContext(Dispatchers.IO) {
            if (!hasVault()) return@withContext Result.failure(IllegalStateException("No vault found."))
            val bytes = runCatching { vaultFile.readBytes() }
                .getOrElse { return@withContext Result.failure(it) }
            NativeVault.unlockVault(bytes, masterPassphrase).map { entries ->
                val pending = drainPendingAutofillEntries()
                val merged = if (pending.isNotEmpty()) {
                    (entries + pending).distinctBy { "${it.url}|${it.packageName}|${it.username}" }
                } else entries
                cachedEntries = merged
                activePassphrase = masterPassphrase
                lastUnlockMs = System.currentTimeMillis()
                if (pending.isNotEmpty()) {
                    NativeVault.sealVault(merged, masterPassphrase).onSuccess { writeAtomic(it) }
                }
                merged
            }
        }

    fun saveAutofillEntryNow(entry: VaultEntry): Boolean {
        val pass = activePassphrase ?: return false
        val current = cachedEntries ?: emptyList()
        val updated = (current.filterNot {
            it.url.isNotBlank() && it.url == entry.url && it.username == entry.username
        } + entry)
        return NativeVault.sealVault(updated, pass).map { bytes ->
            writeAtomic(bytes)
            cachedEntries = updated
            lastUnlockMs = System.currentTimeMillis()
            true
        }.getOrDefault(false)
    }

    fun queuePendingAutofillEntry(entry: VaultEntry) {
        val raw = com.lazyflow.security.core.KeystoreBox.decrypt(
            prefs.getString("pending_autofill", "") ?: ""
        ).ifBlank { "[]" }
        runCatching {
            val arr = org.json.JSONArray(raw)
            arr.put(org.json.JSONObject().apply {
                put("id", entry.id)
                put("title", entry.title)
                put("url", entry.url)
                put("package_name", entry.packageName)
                put("username", entry.username)
                put("password", entry.password)
                put("entry_type", entry.entryType)
            })
            prefs.edit().putString(
                "pending_autofill",
                com.lazyflow.security.core.KeystoreBox.encrypt(arr.toString())
            ).apply()
        }
    }

    private fun drainPendingAutofillEntries(): List<VaultEntry> {
        val stored = prefs.getString("pending_autofill", null) ?: return emptyList()
        prefs.edit().remove("pending_autofill").apply()
        val raw = com.lazyflow.security.core.KeystoreBox.decrypt(stored)
        if (raw.isBlank()) return emptyList()
        return runCatching {
            val arr = org.json.JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    add(
                        VaultEntry(
                            id = o.optString("id"),
                            title = o.optString("title"),
                            url = o.optString("url"),
                            packageName = o.optString("package_name"),
                            username = o.optString("username"),
                            password = o.optString("password"),
                            entryType = o.optString("entry_type", "password")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun getBiometricPassphrase(): String? {
        val enc = prefs.getString("bio_pass_ct", null) ?: return null
        val iv = prefs.getString("bio_pass_iv", null) ?: return null
        return runCatching {
            val key = getOrCreateKeystoreKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, Base64.decode(iv, Base64.NO_WRAP)))
            String(cipher.doFinal(Base64.decode(enc, Base64.NO_WRAP)), Charsets.UTF_8)
        }.getOrNull()
    }

    fun saveWrappedPassphrase(passphrase: String): Boolean {
        return runCatching {
            val key = getOrCreateKeystoreKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val ct = cipher.doFinal(passphrase.toByteArray(Charsets.UTF_8))
            prefs.edit()
                .putString("bio_pass_ct", Base64.encodeToString(ct, Base64.NO_WRAP))
                .putString("bio_pass_iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                .putBoolean("bio_enabled", true)
                .apply()
            true
        }.getOrDefault(false)
    }

    fun disableBiometric() {
        prefs.edit()
            .remove("bio_pass_ct")
            .remove("bio_pass_iv")
            .putBoolean("bio_enabled", false)
            .apply()
    }

    private fun hasWrappedPassphrase(): Boolean =
        !prefs.getString("bio_pass_ct", null).isNullOrBlank() &&
            !prefs.getString("bio_pass_iv", null).isNullOrBlank()

    suspend fun saveEntries(entries: List<VaultEntry>): Result<Unit> = withContext(Dispatchers.IO) {
        val pass = activePassphrase
            ?: return@withContext Result.failure(IllegalStateException("Vault is locked."))
        NativeVault.sealVault(entries, pass).map { bytes ->
            writeAtomic(bytes)
            cachedEntries = entries
            lastUnlockMs = System.currentTimeMillis()
        }
    }

    fun createPasskeyEntry(rpId: String, username: String, title: String = rpId): VaultEntry {
        val credBytes = ByteArray(16).apply { SecureRandom().nextBytes(this) }
        val credId = Base64.encodeToString(credBytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
        return VaultEntry(
            id = UUID.randomUUID().toString(),
            title = title.ifBlank { rpId },
            url = if (rpId.startsWith("http")) rpId else "https://$rpId",
            username = username,
            password = "",
            entryType = "passkey",
            passkeyRpId = rpId.removePrefix("https://").removePrefix("http://").substringBefore("/"),
            passkeyCredId = credId,
            notes = "Local passkey record (Android 13+ compatible; Credential Provider API requires Android 14+ for system-wide browser passkeys)."
        )
    }

    fun exportEncryptedBytes(): ByteArray? = runCatching {
        if (vaultFile.exists()) vaultFile.readBytes() else null
    }.getOrNull()

    suspend fun importEncryptedBytes(bytes: ByteArray, passphrase: String): Result<List<VaultEntry>> =
        withContext(Dispatchers.IO) {
            NativeVault.unlockVault(bytes, passphrase).map { imported ->
                val current = cachedEntries ?: emptyList()
                val merged = (current + imported).distinctBy { "${it.title}|${it.url}|${it.username}" }
                saveEntries(merged)
                merged
            }
        }

    /**
     * Imports Google Password Manager / Chrome / Bitwarden CSV exports locally.
     * Expected header contains name/title, url, username, password.
     */
    fun parseCsvImport(csv: String): List<VaultEntry> {
        val lines = csv.replace("\r\n", "\n").lines().filter { it.isNotBlank() }
        if (lines.size < 2) return emptyList()
        val header = splitCsvLine(lines.first()).map { it.trim().lowercase() }
        val nameIdx = header.indexOfFirst { it == "name" || it == "title" }
        val urlIdx = header.indexOfFirst { it == "url" || it == "login_uri" || it == "website" }
        val userIdx = header.indexOfFirst { it == "username" || it == "login_username" || it == "email" }
        val passIdx = header.indexOfFirst { it == "password" || it == "login_password" }
        val totpIdx = header.indexOfFirst { it == "login_totp" || it == "totp" }
        val noteIdx = header.indexOfFirst { it == "note" || it == "notes" }

        if (passIdx < 0 && userIdx < 0) return emptyList()

        return lines.drop(1).mapNotNull { raw ->
            val cols = splitCsvLine(raw)
            val title = cols.getOrNull(nameIdx).orEmpty().ifBlank { cols.getOrNull(urlIdx).orEmpty() }
            if (title.isBlank()) return@mapNotNull null
            VaultEntry(
                id = UUID.randomUUID().toString(),
                title = title,
                url = cols.getOrNull(urlIdx).orEmpty(),
                username = cols.getOrNull(userIdx).orEmpty(),
                password = cols.getOrNull(passIdx).orEmpty(),
                totpSecret = cols.getOrNull(totpIdx).orEmpty(),
                notes = cols.getOrNull(noteIdx).orEmpty(),
                entryType = "password"
            )
        }
    }

    /**
     * Opt-in Have I Been Pwned k-anonymity breach check.
     * Sends ONLY the first 5 uppercase hex chars of SHA-1; compares the remaining 35 chars locally.
     */
    suspend fun checkHibpBreaches(entries: List<VaultEntry>): Map<String, Int> = withContext(Dispatchers.IO) {
        val breached = mutableMapOf<String, Int>()
        val prefixCache = mutableMapOf<String, String>()
        for (e in entries) {
            if (e.entryType != "password" || e.password.isEmpty()) continue
            val (prefix, suffix) = NativeVault.hibpSplit(e.password) ?: continue
            val body = prefixCache.getOrPut(prefix) {
                fetchHibpRange(prefix).orEmpty()
            }
            for (line in body.lines()) {
                val parts = line.split(':')
                if (parts.size == 2 && parts[0].equals(suffix, ignoreCase = true)) {
                    breached[e.id] = parts[1].trim().toIntOrNull() ?: 1
                    break
                }
            }
        }
        breached
    }

    private fun fetchHibpRange(prefix: String): String? {
        return runCatching {
            val conn = (URL("https://api.pwnedpasswords.com/range/$prefix").openConnection() as HttpURLConnection).apply {
                connectTimeout = 6000
                readTimeout = 8000
                setRequestProperty("User-Agent", "LazyFlow-PasswordCheckup/2.0")
                setRequestProperty("Add-Padding", "true")
            }
            try {
                if (conn.responseCode in 200..299) conn.inputStream.bufferedReader().use { it.readText() } else null
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }

    /**
     * Copies a secret to clipboard with Android 13+ EXTRA_IS_SENSITIVE flag and auto-clears after 30s.
     */
    fun copySensitive(label: String, secret: String, autoClearMs: Long = 30_000L) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText(label, secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        if (autoClearMs > 0L) {
            mainHandler.postDelayed({
                runCatching {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip()
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            }, autoClearMs)
        }
    }

    private fun writeAtomic(bytes: ByteArray) {
        val tmp = File(context.filesDir, "$FILE_NAME.tmp")
        tmp.writeBytes(bytes)
        if (!tmp.renameTo(vaultFile)) {
            vaultFile.writeBytes(bytes)
            tmp.delete()
        }
    }

    private fun getOrCreateKeystoreKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    private fun splitCsvLine(line: String): List<String> {
        val out = mutableListOf<String>()
        val cur = StringBuilder()
        var inQuotes = false
        var i = 0
        while (i < line.length) {
            val c = line[i]
            when {
                c == '"' && inQuotes && i + 1 < line.length && line[i + 1] == '"' -> {
                    cur.append('"'); i++
                }
                c == '"' -> inQuotes = !inQuotes
                c == ',' && !inQuotes -> { out.add(cur.toString()); cur.clear() }
                else -> cur.append(c)
            }
            i++
        }
        out.add(cur.toString())
        return out
    }
}
