package com.mulverse.safe.deviceapps

import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.util.Base64
import android.view.WindowManager
import android.view.autofill.AutofillManager
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.io.ByteArrayOutputStream

class DeviceAppsModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("DeviceApps")

    AsyncFunction("setScreenProtectionAsync") { enabled: Boolean ->
      val activity = appContext.currentActivity ?: return@AsyncFunction false
      activity.runOnUiThread {
        if (enabled) {
          activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
          activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
      }
      true
    }

    AsyncFunction("syncAutofillCredentialsAsync") { credentialsJson: String ->
      val context = appContext.reactContext ?: return@AsyncFunction false
      AutofillVaultStore.saveCredentialsJson(context, credentialsJson)
      true
    }

    AsyncFunction("isAutofillEnabledAsync") {
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return@AsyncFunction false
      val context = appContext.reactContext ?: return@AsyncFunction false
      val afm = context.getSystemService(AutofillManager::class.java)
      afm?.hasEnabledAutofillServices() == true
    }

    AsyncFunction("openAutofillSettingsAsync") {
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return@AsyncFunction false
      val context = appContext.reactContext ?: return@AsyncFunction false
      val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
        data = Uri.parse("package:${context.packageName}")
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      }
      context.startActivity(intent)
      true
    }

    AsyncFunction("getInstalledAppsAsync") {
      val context = appContext.reactContext ?: return@AsyncFunction emptyList<Map<String, String>>()
      val pm = context.packageManager
      val intent = Intent(Intent.ACTION_MAIN, null).apply {
        addCategory(Intent.CATEGORY_LAUNCHER)
      }

      val resolved = pm.queryIntentActivities(intent, 0)
      val seen = HashSet<String>()
      val apps = ArrayList<Map<String, String>>()

      for (info in resolved) {
        val pkg = info.activityInfo?.packageName ?: continue
        if (pkg == context.packageName || !seen.add(pkg)) continue

        val label = info.loadLabel(pm)?.toString()?.trim().orEmpty()
        if (label.isEmpty()) continue

        val iconBase64 = drawableToBase64(info.loadIcon(pm))
        apps.add(
          mapOf(
            "name" to label,
            "packageName" to pkg,
            "iconUri" to "data:image/png;base64,$iconBase64"
          )
        )
      }

      apps.sortBy { it["name"]?.lowercase() }
      apps
    }
  }

  private fun drawableToBase64(drawable: Drawable): String {
    val size = 72
    val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
    val canvas = Canvas(bitmap)
    if (drawable is BitmapDrawable && drawable.bitmap != null) {
      val scaled = Bitmap.createScaledBitmap(drawable.bitmap, size, size, true)
      canvas.drawBitmap(scaled, 0f, 0f, null)
    } else {
      drawable.setBounds(0, 0, size, size)
      drawable.draw(canvas)
    }
    val stream = ByteArrayOutputStream()
    bitmap.compress(Bitmap.CompressFormat.PNG, 90, stream)
    return Base64.encodeToString(stream.toByteArray(), Base64.NO_WRAP)
  }
}
