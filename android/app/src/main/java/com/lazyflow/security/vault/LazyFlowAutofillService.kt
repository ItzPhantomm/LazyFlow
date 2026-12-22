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
import com.lazyflow.security.R
import com.lazyflow.security.core.NativeEngine

/**
 * Smart, uncluttered native Android AutofillService (Android 8.0+ / Android 13+).
 * - On SIGN-UP forms or when no saved login exists: shows only the clean "Strong password" option.
 * - On SIGN-IN forms with saved logins: shows only the matching login(s) (or Unlock if locked).
 * - Tapping "Strong password" launches the clean Material 3 SuggestPasswordActivity and fills ALL password fields.
 * - Submitting a login/signup opens the minimal Material 3 SavePasswordActivity sheet.
 * - Anti-phishing refusal: blocks autofilling passwords into flagged phishing/IP-logger sites.
 */
class LazyFlowAutofillService : AutofillService() {

    private data class ParsedForm(
        val usernameId: AutofillId? = null,
        val passwordIds: List<AutofillId> = emptyList(),
        val usernameValue: String = "",
        val passwordValue: String = "",
        val webDomain: String? = null,
        val packageName: String? = null,
        val looksLikeSignup: Boolean = false
    ) {
        val primaryPasswordId: AutofillId? get() = passwordIds.firstOrNull()
    }

    private fun autofillRow(title: String, subtitle: String): RemoteViews {
        return RemoteViews(packageName, R.layout.autofill_item).apply {
            setTextViewText(R.id.af_title, title)
            setTextViewText(R.id.af_subtitle, subtitle)
        }
    }

    private fun buildStrongPasswordDataset(form: ParsedForm, domain: String?): Dataset {
        val suggestIntent = Intent(this, SuggestPasswordActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            putParcelableArrayListExtra(
                SuggestPasswordActivity.EXTRA_PASS_IDS,
                ArrayList(form.passwordIds)
            )
            putExtra(SuggestPasswordActivity.EXTRA_DOMAIN, domain.orEmpty())
        }
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val pi = PendingIntent.getActivity(this, 702, suggestIntent, flags)
        val detail = if (form.passwordIds.size > 1) "Password & confirm" else domain?.ifBlank { "Generate" } ?: "Generate"
        return Dataset.Builder(autofillRow("Strong password", detail)).apply {
            setAuthentication(pi.intentSender)
            form.passwordIds.forEach { pid -> setValue(pid, null) }
        }.build()
    }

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
        if (form.usernameId == null && form.passwordIds.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val domain = form.webDomain
        if (!domain.isNullOrBlank()) {
            val check = NativeEngine.checkUrl("https://$domain")
            if (check.isRisky) {
                val warnView = autofillRow("Blocked by LazyFlow", check.threatType)
                val ds = Dataset.Builder(warnView).apply {
                    form.passwordIds.forEach { setValue(it, null) }
                }.build()
                callback.onSuccess(FillResponse.Builder().addDataset(ds).build())
                return
            }
        }

        val respBuilder = FillResponse.Builder()
        var addedAny = false
        val entries = VaultManager.cachedEntries
        val matches = if (entries != null) {
            entries.filter { e ->
                (e.entryType == "password" || e.entryType == "passkey") && (
                    (!domain.isNullOrBlank() && e.url.contains(domain, ignoreCase = true)) ||
                        (!form.packageName.isNullOrBlank() && e.packageName == form.packageName) ||
                        (!domain.isNullOrBlank() && e.title.contains(domain.substringBefore('.'), ignoreCase = true))
                    )
            }.take(4)
        } else {
            emptyList()
        }

        when {
            // 1. Signup form -> prioritize ONLY the clean Strong password sheet
            form.looksLikeSignup && form.passwordIds.isNotEmpty() -> {
                respBuilder.addDataset(buildStrongPasswordDataset(form, domain))
                addedAny = true
            }
            // 2. Unlocked and saved logins exist -> show matching login(s) cleanly
            matches.isNotEmpty() -> {
                for (entry in matches) {
                    val subtitle = if (entry.entryType == "passkey") {
                        "Passkey · ${entry.username}"
                    } else {
                        entry.username.ifBlank { domain.orEmpty() }
                    }
                    val ds = Dataset.Builder(autofillRow(entry.title, subtitle))
                    form.usernameId?.let { ds.setValue(it, AutofillValue.forText(entry.username)) }
                    if (entry.entryType == "password" && entry.password.isNotEmpty()) {
                        form.primaryPasswordId?.let { ds.setValue(it, AutofillValue.forText(entry.password)) }
                    }
                    respBuilder.addDataset(ds.build())
                    addedAny = true
                }
            }
            // 3. Vault is unlocked but NO saved login exists for this site -> suggest Strong password directly
            entries != null && form.passwordIds.isNotEmpty() -> {
                respBuilder.addDataset(buildStrongPasswordDataset(form, domain))
                addedAny = true
            }
            // 4. Vault is locked on a sign-in form -> single clean Unlock row (no duplicate clutter)
            entries == null -> {
                val intent = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                } else {
                    PendingIntent.FLAG_UPDATE_CURRENT
                }
                val pi = PendingIntent.getActivity(this, 701, intent, flags)
                val ds = Dataset.Builder(autofillRow("LazyFlow Passwords", "Unlock vault")).apply {
                    setAuthentication(pi.intentSender)
                    form.usernameId?.let { setValue(it, null) }
                    form.passwordIds.forEach { setValue(it, null) }
                }.build()
                respBuilder.addDataset(ds)
                addedAny = true
            }
        }

        val saveIds = buildList {
            form.usernameId?.let(::add)
            addAll(form.passwordIds)
        }.toTypedArray()

        if (saveIds.isNotEmpty() && form.passwordIds.isNotEmpty()) {
            respBuilder.setSaveInfo(
                SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, saveIds).build()
            )
        }

        if (addedAny || form.passwordIds.isNotEmpty()) {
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

        val sheetIntent = Intent(this, SavePasswordActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            putExtra(SavePasswordActivity.EXTRA_TITLE, title)
            putExtra(SavePasswordActivity.EXTRA_URL, if (domain.isNotBlank()) "https://$domain" else "")
            putExtra(SavePasswordActivity.EXTRA_PKG, pkg)
            putExtra(SavePasswordActivity.EXTRA_USER, form.usernameValue.trim())
            putExtra(SavePasswordActivity.EXTRA_PASS, form.passwordValue)
        }

        callback.onSuccess()
        runCatching { startActivity(sheetIntent) }
    }

    private fun parseStructure(structure: AssistStructure): ParsedForm {
        var userId: AutofillId? = null
        val passIds = mutableListOf<AutofillId>()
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
                textLower.contains("register") ||
                hintText.contains("new password") ||
                hintText.contains("confirm password") ||
                hintText.contains("repeat password") ||
                idEntry.contains("confirm")
            ) {
                signupCue = true
            }

            val isPasswordField = hints.any { it.contains("password") } ||
                idEntry.contains("pass") ||
                hintText.contains("password")

            val isUserField = !isPasswordField && (
                hints.any { it.contains("username") || it.contains("email") } ||
                    idEntry.contains("user") ||
                    idEntry.contains("email") ||
                    hintText.contains("email") ||
                    hintText.contains("username")
                )

            val afId = node.autofillId
            if (isPasswordField && afId != null) {
                if (!passIds.contains(afId)) passIds.add(afId)
                val v = node.autofillValue
                if (passVal.isBlank() && v != null && v.isText) {
                    passVal = v.textValue.toString()
                }
            } else if (isUserField && afId != null && userId == null) {
                userId = afId
                val v = node.autofillValue
                if (v != null && v.isText) {
                    userVal = v.textValue.toString()
                }
            }

            for (i in 0 until node.childCount) {
                walk(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            walk(structure.getWindowNodeAt(i).rootViewNode)
        }
        return ParsedForm(userId, passIds, userVal, passVal, domain, pkg, signupCue || passIds.size > 1)
    }
}
