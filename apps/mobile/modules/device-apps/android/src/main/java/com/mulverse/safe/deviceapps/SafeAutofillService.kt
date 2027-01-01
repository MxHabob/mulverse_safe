package com.mulverse.safe.deviceapps

import android.annotation.SuppressLint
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
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.annotation.RequiresApi
import androidx.autofill.inline.v1.InlineSuggestionUi

@RequiresApi(Build.VERSION_CODES.O)
class SafeAutofillService : AutofillService() {

  private data class ParsedFields(
    var usernameId: AutofillId? = null,
    var passwordId: AutofillId? = null,
    var usernameValue: String? = null,
    var passwordValue: String? = null,
    var webDomain: String? = null,
  )

  private fun traverseNode(node: AssistStructure.ViewNode, out: ParsedFields) {
    if (out.webDomain == null && !node.webDomain.isNullOrBlank()) {
      out.webDomain = node.webDomain
    }

    val id = node.autofillId
    if (id != null) {
      val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
      val inputType = node.inputType
      val isPasswordType =
        (inputType and InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT &&
          (inputType and InputType.TYPE_MASK_VARIATION).let { v ->
            v == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
              v == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
              v == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
          }
      val isEmailOrUser =
        hints.any {
          it.contains(View.AUTOFILL_HINT_USERNAME) ||
            it.contains(View.AUTOFILL_HINT_EMAIL_ADDRESS) ||
            it.contains("email") ||
            it.contains("user")
        } || (inputType and InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS) == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS

      if (hints.any { it.contains(View.AUTOFILL_HINT_PASSWORD) } || isPasswordType) {
        if (out.passwordId == null) {
          out.passwordId = id
          out.passwordValue = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
        }
      } else if (isEmailOrUser || (node.isFocusable && out.usernameId == null && node.className?.contains("EditText") == true)) {
        if (out.usernameId == null) {
          out.usernameId = id
          out.usernameValue = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
        }
      }
    }

    for (i in 0 until node.childCount) {
      traverseNode(node.getChildAt(i), out)
    }
  }

  @SuppressLint("RestrictedApi")
  override fun onFillRequest(
    request: FillRequest,
    cancellationSignal: CancellationSignal,
    callback: FillCallback,
  ) {
    val structure = request.fillContexts.lastOrNull()?.structure
    if (structure == null) {
      callback.onSuccess(null)
      return
    }

    val fields = ParsedFields()
    for (i in 0 until structure.windowNodeCount) {
      val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
      traverseNode(root, fields)
    }

    if (fields.usernameId == null && fields.passwordId == null) {
      callback.onSuccess(null)
      return
    }

    val packageName = structure.activityComponent?.packageName
    val matches = AutofillVaultStore.findMatches(this, packageName, fields.webDomain)
    if (matches.isEmpty()) {
      callback.onSuccess(null)
      return
    }

    val responseBuilder = FillResponse.Builder()
    val inlineSpecs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
      request.inlineSuggestionsRequest?.inlinePresentationSpecs
    } else {
      null
    }

    val attributionIntent = PendingIntent.getActivity(
      this,
      0,
      packageManager.getLaunchIntentForPackage(this.packageName) ?: Intent(),
      PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    matches.forEachIndexed { idx, cred ->
      val presentation = RemoteViews(this.packageName, android.R.layout.simple_list_item_2).apply {
        setTextViewText(android.R.id.text1, cred.service)
        setTextViewText(android.R.id.text2, cred.username)
      }

      val datasetBuilder = Dataset.Builder(presentation)
      fields.usernameId?.let { uId ->
        datasetBuilder.setValue(uId, AutofillValue.forText(cred.username))
      }
      fields.passwordId?.let { pId ->
        datasetBuilder.setValue(pId, AutofillValue.forText(cred.password))
      }

      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && !inlineSpecs.isNullOrEmpty()) {
        val spec = inlineSpecs[idx.coerceAtMost(inlineSpecs.size - 1)]
        val slice = InlineSuggestionUi.newContentBuilder(attributionIntent)
          .setTitle(cred.service)
          .setSubtitle(cred.username)
          .build()
          .slice
        datasetBuilder.setInlinePresentation(InlinePresentation(slice, spec, false))
      }

      responseBuilder.addDataset(datasetBuilder.build())
    }

    val saveIds = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
    if (saveIds.isNotEmpty() && fields.passwordId != null) {
      responseBuilder.setSaveInfo(
        SaveInfo.Builder(
          SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD,
          saveIds,
        ).build(),
      )
    }

    callback.onSuccess(responseBuilder.build())
  }

  override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
    val structure = request.fillContexts.lastOrNull()?.structure
    if (structure == null) {
      callback.onSuccess()
      return
    }

    val fields = ParsedFields()
    for (i in 0 until structure.windowNodeCount) {
      val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
      traverseNode(root, fields)
    }

    val user = fields.usernameValue?.trim().orEmpty()
    val pass = fields.passwordValue.orEmpty()
    if (user.isNotEmpty() && pass.isNotEmpty()) {
      val pkg = structure.activityComponent?.packageName?.trim()?.lowercase().orEmpty()
      val normalizedDomain = fields.webDomain?.trim()?.lowercase()?.takeIf { it.isNotBlank() }
      val domain = normalizedDomain ?: pkg
      if (domain.isBlank()) {
        callback.onSuccess()
        return
      }
      val label = domain.removePrefix("www.").substringBefore(".").replaceFirstChar { it.uppercase() }
      AutofillVaultStore.upsert(this, label.ifBlank { "App" }, domain, user, pass)
    }

    callback.onSuccess()
  }
}
