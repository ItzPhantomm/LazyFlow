package com.lazyflow.security.vault

import android.app.assist.AssistStructure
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
import com.lazyflow.security.R
import com.lazyflow.security.core.NativeEngine
import com.lazyflow.security.core.VaultEntry

/**
 * Native Android AutofillService (works on Android 8.0 through Android 15, including Android 13).
 *
 * Unique LazyFlow synergy:
 * Before autofilling any password, checks the destination web domain against LazyFlow's
 * Rust anti-phishing & IP-logger engine — refuses to autofill on flagged lookalike/phishing sites!
 */
class LazyFlowAutofillService : AutofillService() {

    private data class ParsedForm(
        val usernameId: AutofillId? = null,
        val passwordId: AutofillId? = null,
        val webDomain: String? = null,
        val packageName: String? = null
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

        val entries = VaultManager.cachedEntries
        if (entries.isNullOrEmpty()) {
            callback.onSuccess(null)
            return
        }

        // Anti-phishing autofill guard: never leak credentials into a detected phishing site!
        val domain = form.webDomain
        if (!domain.isNullOrBlank()) {
            val check = NativeEngine.checkUrl("https://$domain")
            if (check.isRisky) {
                val warnView = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, "LazyFlow blocked autofill (phishing risk)")
                }
                val builder = FillResponse.Builder()
                val ds = Dataset.Builder(warnView)
                form.passwordId?.let { ds.setValue(it, null) }
                builder.addDataset(ds.build())
                callback.onSuccess(builder.build())
                return
            }
        }

        val matches = entries.filter { e ->
            e.entryType == "password" && (
                (!domain.isNullOrBlank() && e.url.contains(domain, ignoreCase = true)) ||
                    (!form.packageName.isNullOrBlank() && e.packageName == form.packageName) ||
                    (!domain.isNullOrBlank() && e.title.contains(domain.substringBefore('.'), ignoreCase = true))
                )
        }.take(5)

        if (matches.isEmpty()) {
            callback.onSuccess(null)
            return
        }

        val respBuilder = FillResponse.Builder()
        for (entry in matches) {
            val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                setTextViewText(android.R.id.text1, "${entry.title} · ${entry.username}")
            }
            val ds = Dataset.Builder(presentation)
            form.usernameId?.let { ds.setValue(it, AutofillValue.forText(entry.username)) }
            form.passwordId?.let { ds.setValue(it, AutofillValue.forText(entry.password)) }
            respBuilder.addDataset(ds.build())
        }

        val saveIds = listOfNotNull(form.usernameId, form.passwordId).toTypedArray()
        if (saveIds.isNotEmpty() && form.passwordId != null) {
            respBuilder.setSaveInfo(
                SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, saveIds).build()
            )
        }

        callback.onSuccess(respBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    private fun parseStructure(structure: AssistStructure): ParsedForm {
        var userId: AutofillId? = null
        var passId: AutofillId? = null
        var domain: String? = null
        var pkg: String? = null

        fun walk(node: AssistStructure.ViewNode?) {
            if (node == null) return
            if (domain.isNullOrBlank() && !node.webDomain.isNullOrBlank()) {
                domain = node.webDomain
            }
            if (pkg.isNullOrBlank() && !node.idPackage.isNullOrBlank()) {
                pkg = node.idPackage
            }
            val hints = node.autofillHints?.map { it.lowercase() } ?: emptyList()
            val idEntry = node.idEntry?.lowercase().orEmpty()
            val hintText = node.hint?.toString()?.lowercase().orEmpty()

            if (passId == null && (hints.any { it.contains("password") } ||
                    idEntry.contains("pass") || hintText.contains("password"))) {
                passId = node.autofillId
            } else if (userId == null && (hints.any { it.contains("username") || it.contains("email") } ||
                    idEntry.contains("user") || idEntry.contains("email") || hintText.contains("email") || hintText.contains("username"))) {
                userId = node.autofillId
            }

            for (i in 0 until node.childCount) {
                walk(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            walk(structure.getWindowNodeAt(i).rootViewNode)
        }
        return ParsedForm(userId, passId, domain, pkg)
    }
}
