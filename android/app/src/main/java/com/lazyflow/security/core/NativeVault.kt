package com.lazyflow.security.core

import org.json.JSONArray
import org.json.JSONObject

data class VaultEntry(
    val id: String,
    val title: String,
    val url: String = "",
    val packageName: String = "",
    val username: String = "",
    val password: String = "",
    val totpSecret: String = "",
    val notes: String = "",
    val entryType: String = "password", // "password" | "passkey" | "note"
    val passkeyRpId: String = "",
    val passkeyCredId: String = "",
    val favorite: Boolean = false,
    val createdAt: Long = System.currentTimeMillis(),
    val updatedAt: Long = System.currentTimeMillis()
)

data class TotpCode(
    val code: String,
    val remainingSecs: Long,
    val period: Long = 30L
)

data class CheckupFinding(
    val entryId: String,
    val title: String,
    val issue: String,
    val severity: String,
    val detail: String
)

data class VaultCheckupReport(
    val totalEntries: Int = 0,
    val score: Int = 100,
    val weakCount: Int = 0,
    val reusedCount: Int = 0,
    val missing2faCount: Int = 0,
    val passkeyCount: Int = 0,
    val findings: List<CheckupFinding> = emptyList()
)

object NativeVault {
    val loaded: Boolean = NativeEngine.loaded

    private external fun nativeSealVault(vaultJson: String, passphrase: String): String
    private external fun nativeUnlockVault(envelopeHex: String, passphrase: String): String
    private external fun nativeGeneratePassword(length: Int, upper: Boolean, lower: Boolean, digits: Boolean, symbols: Boolean): String
    private external fun nativeGeneratePassphrase(words: Int, separator: String): String
    private external fun nativeComputeTotp(secret: String, unixSecs: Long): String
    private external fun nativeAuditVault(vaultJson: String): String
    private external fun nativeHibpHash(password: String): String

    fun sealVault(entries: List<VaultEntry>, passphrase: String): Result<ByteArray> {
        if (!loaded) return Result.failure(IllegalStateException("Rust vault core unavailable"))
        return runCatching {
            val json = entriesToJson(entries)
            val obj = JSONObject(nativeSealVault(json, passphrase))
            if (!obj.optBoolean("ok")) error(obj.optString("error", "Encryption failed"))
            hexToBytes(obj.getString("hex"))
        }
    }

    fun unlockVault(envelope: ByteArray, passphrase: String): Result<List<VaultEntry>> {
        if (!loaded) return Result.failure(IllegalStateException("Rust vault core unavailable"))
        return runCatching {
            val hex = bytesToHex(envelope)
            val obj = JSONObject(nativeUnlockVault(hex, passphrase))
            if (!obj.optBoolean("ok")) error(obj.optString("error", "Wrong passphrase"))
            val dataJson = obj.getString("data")
            parseEntries(dataJson)
        }
    }

    fun generatePassword(length: Int, upper: Boolean, lower: Boolean, digits: Boolean, symbols: Boolean): String {
        if (!loaded) return ""
        return nativeGeneratePassword(length, upper, lower, digits, symbols)
    }

    fun generatePassphrase(words: Int = 4, separator: String = "-"): String {
        if (!loaded) return ""
        return nativeGeneratePassphrase(words, separator)
    }

    fun computeTotp(secretB32: String, unixSecs: Long = System.currentTimeMillis() / 1000L): TotpCode? {
        if (!loaded || secretB32.isBlank()) return null
        return runCatching {
            val obj = JSONObject(nativeComputeTotp(secretB32, unixSecs))
            if (obj.has("error")) return null
            TotpCode(
                code = obj.getString("code"),
                remainingSecs = obj.optLong("remaining_secs", 30L),
                period = obj.optLong("period", 30L)
            )
        }.getOrNull()
    }

    fun auditVault(entries: List<VaultEntry>): VaultCheckupReport {
        if (!loaded) return VaultCheckupReport(totalEntries = entries.size)
        return runCatching {
            val obj = JSONObject(nativeAuditVault(entriesToJson(entries)))
            if (obj.has("error")) return VaultCheckupReport(totalEntries = entries.size)
            val arr = obj.optJSONArray("findings") ?: JSONArray()
            val findings = buildList {
                for (i in 0 until arr.length()) {
                    val f = arr.getJSONObject(i)
                    add(
                        CheckupFinding(
                            entryId = f.optString("entry_id"),
                            title = f.optString("title"),
                            issue = f.optString("issue"),
                            severity = f.optString("severity"),
                            detail = f.optString("detail")
                        )
                    )
                }
            }
            VaultCheckupReport(
                totalEntries = obj.optInt("total_entries"),
                score = obj.optInt("score", 100),
                weakCount = obj.optInt("weak_count"),
                reusedCount = obj.optInt("reused_count"),
                missing2faCount = obj.optInt("missing_2fa_count"),
                passkeyCount = obj.optInt("passkey_count"),
                findings = findings
            )
        }.getOrDefault(VaultCheckupReport(totalEntries = entries.size))
    }

    fun hibpSplit(password: String): Pair<String, String>? {
        if (!loaded || password.isEmpty()) return null
        return runCatching {
            val obj = JSONObject(nativeHibpHash(password))
            obj.getString("prefix") to obj.getString("suffix")
        }.getOrNull()
    }

    fun entriesToJson(entries: List<VaultEntry>): String {
        val arr = JSONArray()
        entries.forEach { e ->
            arr.put(
                JSONObject().apply {
                    put("id", e.id)
                    put("title", e.title)
                    put("url", e.url)
                    put("package_name", e.packageName)
                    put("username", e.username)
                    put("password", e.password)
                    put("totp_secret", e.totpSecret)
                    put("notes", e.notes)
                    put("entry_type", e.entryType)
                    put("passkey_rp_id", e.passkeyRpId)
                    put("passkey_cred_id", e.passkeyCredId)
                    put("favorite", e.favorite)
                    put("created_at", e.createdAt)
                    put("updated_at", e.updatedAt)
                }
            )
        }
        return JSONObject().put("entries", arr).toString()
    }

    fun parseEntries(json: String): List<VaultEntry> {
        val root = JSONObject(json)
        val arr = root.optJSONArray("entries") ?: return emptyList()
        return buildList {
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
                        totpSecret = o.optString("totp_secret"),
                        notes = o.optString("notes"),
                        entryType = o.optString("entry_type", "password"),
                        passkeyRpId = o.optString("passkey_rp_id"),
                        passkeyCredId = o.optString("passkey_cred_id"),
                        favorite = o.optBoolean("favorite", false),
                        createdAt = o.optLong("created_at", System.currentTimeMillis()),
                        updatedAt = o.optLong("updated_at", System.currentTimeMillis())
                    )
                )
            }
        }
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val chars = "0123456789abcdef".toCharArray()
        val out = CharArray(bytes.size * 2)
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            out[i * 2] = chars[v ushr 4]
            out[i * 2 + 1] = chars[v and 0x0F]
        }
        return String(out)
    }

    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length
        val out = ByteArray(len / 2)
        var i = 0
        while (i < len) {
            out[i / 2] = ((Character.digit(hex[i], 16) shl 4) + Character.digit(hex[i + 1], 16)).toByte()
            i += 2
        }
        return out
    }
}
