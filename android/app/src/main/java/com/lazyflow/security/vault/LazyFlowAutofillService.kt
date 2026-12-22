package com.lazyflow.security.vault

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.lazyflow.security.MainActivity
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.core.NativeVault
import com.lazyflow.security.core.VaultEntry
import java.util.UUID

/**
 * Full-featured native Android AutofillService (Android 8.0+ / Android 13+).
 * - Shows saved login fill popup matching web domain or Android package.
 * - Suggests a strong CSPRNG password when signing up / creating an account.
 * - Prompts to SAVE new passwords via `SaveInfo` + real `onSaveRequest`.
 * - Anti-phishing refusal: blocks autofilling passwords into flagged phishing/IP-logger sites.
 * - Prompts to unlock LazyFlow when the vault is locked.
 */
class LazyFlowAutofillService : AutofillService() {

    private data class ParsedForm(
        val usernameId: AutofillId? = null,
        val passwordId: AutofillId? = null,
        val usernameValue: String = "",
        val passwordValue: String = "",
        val webDomain: String? = null,
        val packageName: String? = null,
        val looksLikeSignup: Boolean = false
    )

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure ?: run {
            callback.onSuccess(null)
            return
        }
        val form = parseStructure(structure)
        if (form.usernameId == null && form.passwordId == null) {
            callback.onSuccess(null)
            return
        }

        // Anti-phishing autofill guard: never leak credentials into a flagged phishing site!
        val domain = form.webDomain
        if (!domain.isNullOrBlank()) {
            val check = NativeEngine.checkUrl("https://$domain")
            if (check.isRisky) {
                val warnView = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, "LazyFlow blocked autofill (${check.threatType})")
                }
                val builder = FillResponse.Builder()
                val ds = Dataset.Builder(warnView)
                form.passwordId?.let { ds.setValue(it, null) }
                builder.addDataset(ds.build())
                callback.onSuccess(builder.build())
                return
            }
        }

        val respBuilder = FillResponse.Builder()
        var addedAny = false
        val entries = VaultManager.cachedEntries

        if (entries == null) {
            // Vault is locked — offer a clean one-tap unlock entry.
            val unlockView = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, "Unlock LazyFlow Passwords")
            }
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pi = PendingIntent.getActivity(this, 701, intent, flags)
            val ds = Dataset.Builder(unlockView).apply {
                setAuthentication(pi.intentSender)
                form.usernameId?.let { setValue(it, null) }
                form.passwordId?.let { setValue(it, null) }
            }
            respBuilder.addDataset(ds.build())
            addedAny = true
        } else {
            val matches = entries.filter { e ->
                e.entryType == "password" && (
                    (!domain.isNullOrBlank() && e.url.contains(domain, ignoreCase = true)) ||
                        (!form.packageName.isNullOrBlank() && e.packageName == form.packageName) ||
                        (!domain.isNullOrBlank() && e.title.contains(domain.substringBefore('.'), ignoreCase = true))
                    )
            }.take(5)

            for (entry in matches) {
                val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, "${entry.title} · ${entry.username}")
                }
                val ds = Dataset.Builder(presentation)
                form.usernameId?.let { ds.setValue(it, AutofillValue.forText(entry.username)) }
                form.passwordId?.let { ds.setValue(it, AutofillValue.forText(entry.password)) }
                respBuilder.addDataset(ds.build())
                addedAny = true
            }
        }

        // Always offer a strong password suggestion on password fields (ideal for signup / create account).
        if (form.passwordId != null && (form.looksLikeSignup || entries?.isEmpty() != false)) {
            val suggested = NativeVault.generatePassword(18, true, true, true, true)
            if (suggested.isNotBlank()) {
                val suggestView = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, "Suggest strong password · ${suggested.take(6)}…")
                }
                val ds = Dataset.Builder(suggestView).apply {
                    setValue(form.passwordId, AutofillValue.forText(suggested))
                }
                respBuilder.addDataset(ds.build())
                addedAny = true
            }
        } else if (form.passwordId != null && addedAny) {
            val suggested = NativeVault.generatePassword(18, true, true, true, true)
            if (suggested.isNotBlank()) {
                val suggestView = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, "Use new strong password")
                }
                val ds = Dataset.Builder(suggestView).apply {
                    setValue(form.passwordId, AutofillValue.forText(suggested))
                }
                respBuilder.addDataset(ds.build())
            }
        }

        // Ask Android to show the "Save password to LazyFlow?" popup on form submit!
        val saveIds = listOfNotNull(form.usernameId, form.passwordId).toTypedArray()
        if (saveIds.isNotEmpty() && form.passwordId != null) {
            respBuilder.setSaveInfo(
                SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, saveIds).build()
            )
        }

        if (addedAny || form.passwordId != null) {
            callback.onSuccess(respBuilder.build())
        } else {
            callback.onSuccess(null)
        }
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess()
            return
        }
        val form = parseStructure(structure)
        if (form.passwordValue.isBlank()) {
            callback.onSuccess()
            return
        }

        val domain = form.webDomain.orEmpty().trim()
        val pkg = form.packageName.orEmpty().trim()
        val title = when {
            domain.isNotBlank() -> domain.removePrefix("www.").substringBefore('.')
                .replaceFirstChar { it.uppercase() }
            pkg.isNotBlank() -> pkg.substringAfterLast('.').replaceFirstChar { it.uppercase() }
            else -> "Saved Login"
        }

        val newEntry = VaultEntry(
            id = UUID.randomUUID().toString(),
            title = title,
            url = if (domain.isNotBlank()) "https://$domain" else "",
            packageName = pkg,
            username = form.usernameValue.trim(),
            password = form.passwordValue,
            entryType = "password"
        )

        val vm = VaultManager(applicationContext)
        if (VaultManager.isUnlocked()) {
            val saved = vm.saveAutofillEntryNow(newEntry)
            if (saved) callback.onSuccess() else callback.onFailure("Could not save to LazyFlow Vault.")
        } else {
            // Queue cleanly inside private Keystore-free metadata or drop safely if no vault exists.
            vm.queuePendingAutofillEntry(newEntry)
            callback.onSuccess()
        }
    }

    private fun parseStructure(structure: AssistStructure): ParsedForm {
        var userId: AutofillId? = null
        var passId: AutofillId? = null
        var userVal = ""
        var passVal = ""
        var domain: String? = null
        var pkg: String? = null
        var signupCue = false

        fun walk(node: AssistStructure.ViewNode?) {
            if (node == null) return
            if (domain.isNullOrBlank() && !node.webDomain.isNullOrBlank()) {
                domain = node.webDomain
            }
            if (pkg.isNullOrBlank() && !node.idPackage.isNullOrBlank()) {
                pkg = node.idPackage
            }
            val textLower = node.text?.toString()?.lowercase().orEmpty()
            val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
            val idEntry = node.idEntry?.lowercase().orEmpty()
            val hintText = node.hint?.toString()?.lowercase().orEmpty()

            if (hints.any { it.contains("newpassword") } ||
                textLower.contains("create account") ||
                textLower.contains("sign up") ||
                hintText.contains("new password") ||
                hintText.contains("confirm password")
            ) {
                signupCue = true
            }

            if (passId == null && (hints.any { it.contains("password") } ||
                    idEntry.contains("pass") || hintText.contains("password"))
            ) {
                passId = node.autofillId
                val v = node.autofillValue
                if (v != null && v.isText) passVal = v.textValue.toString()
            } else if (userId == null && (hints.any { it.contains("username") || it.contains("email") } ||
                    idEntry.contains("user") || idEntry.contains("email") ||
                    hintText.contains("email") || hintText.contains("username"))
            ) {
                userId = node.autofillId
                val v = node.autofillValue
                if (v != null && v.isText) userVal = v.textValue.toString()
            }

            for (i in 0 until node.childCount) {
                walk(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            walk(structure.getWindowNodeAt(i).rootViewNode)
        }
        return ParsedForm(userId, passId, userVal, passVal, domain, pkg, signupCue)
    }
}
