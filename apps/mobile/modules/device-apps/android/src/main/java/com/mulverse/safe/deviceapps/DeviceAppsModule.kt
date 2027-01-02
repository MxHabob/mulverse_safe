package com.mulverse.safe.deviceapps

import android.app.role.RoleManager
import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.provider.Settings
import android.util.Base64
import android.view.WindowManager
import android.view.autofill.AutofillManager
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.io.ByteArrayOutputStream
import java.security.MessageDigest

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

    AsyncFunction("getInstalledAppsAuditAsync") {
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

        val certSha256 = getPackageSha256(pm, pkg)
        val dangerousCount = countDangerousPermissions(pm, pkg)
        apps.add(
          mapOf(
            "name" to label,
            "packageName" to pkg,
            "sha256" to certSha256,
            "dangerousPermissions" to dangerousCount.toString()
          )
        )
      }

      apps.sortBy { it["name"]?.lowercase() }
      apps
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
            "iconUri" to "data:image/webp;base64,$iconBase64"
          )
        )
      }

      apps.sortBy { it["name"]?.lowercase() }
      apps
    }

    AsyncFunction("startLocalVpnAsync") { blockedDomainsJson: String ->
      val context = appContext.reactContext ?: return@AsyncFunction mapOf("status" to "unavailable")
      SafeLocalVpnService.updateBlocklist(blockedDomainsJson)
      val prepIntent = VpnService.prepare(context)
      if (prepIntent != null) {
        val activity = appContext.currentActivity
        if (activity != null) {
          activity.startActivityForResult(prepIntent, 9401)
          return@AsyncFunction mapOf("status" to "permission_requested")
        }
        return@AsyncFunction mapOf("status" to "permission_required")
      }
      val svcIntent = Intent(context, SafeLocalVpnService::class.java).apply {
        action = SafeLocalVpnService.ACTION_START
      }
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        context.startForegroundService(svcIntent)
      } else {
        context.startService(svcIntent)
      }
      mapOf("status" to "started")
    }

    AsyncFunction("stopLocalVpnAsync") {
      val context = appContext.reactContext ?: return@AsyncFunction false
      val svcIntent = Intent(context, SafeLocalVpnService::class.java).apply {
        action = SafeLocalVpnService.ACTION_STOP
      }
      context.startService(svcIntent)
      true
    }

    AsyncFunction("syncVpnBlocklistAsync") { blockedDomainsJson: String ->
      SafeLocalVpnService.updateBlocklist(blockedDomainsJson)
      true
    }

    AsyncFunction("getLocalVpnStatusAsync") {
      mapOf(
        "running" to SafeLocalVpnService.isRunning.get(),
        "inspectedCount" to SafeLocalVpnService.inspectedCount.get(),
        "blockedCount" to SafeLocalVpnService.blockedCount.get(),
        "cacheHitsCount" to SafeLocalVpnService.cacheHitsCount.get(),
        "lastBlockedDomain" to (SafeLocalVpnService.lastBlockedDomain ?: "")
      )
    }

    AsyncFunction("isCallShieldEnabledAsync") {
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return@AsyncFunction false
      val context = appContext.reactContext ?: return@AsyncFunction false
      val rm = context.getSystemService(RoleManager::class.java)
      rm?.isRoleHeld(RoleManager.ROLE_CALL_SCREENING) == true
    }

    AsyncFunction("requestCallShieldRoleAsync") {
      if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return@AsyncFunction false
      val context = appContext.reactContext ?: return@AsyncFunction false
      val activity = appContext.currentActivity ?: return@AsyncFunction false
      val rm = context.getSystemService(RoleManager::class.java) ?: return@AsyncFunction false
      if (!rm.isRoleAvailable(RoleManager.ROLE_CALL_SCREENING)) return@AsyncFunction false
      if (rm.isRoleHeld(RoleManager.ROLE_CALL_SCREENING)) return@AsyncFunction true
      activity.startActivityForResult(rm.createRequestRoleIntent(RoleManager.ROLE_CALL_SCREENING), 9402)
      true
    }

    AsyncFunction("syncCallBlocklistAsync") { prefixesJson: String, numbersJson: String ->
      val context = appContext.reactContext ?: return@AsyncFunction false
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        SafeCallScreeningService.syncRules(context, prefixesJson, numbersJson)
      }
      true
    }

    AsyncFunction("getCallShieldStatusAsync") {
      val blockedCount = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        SafeCallScreeningService.blockedCallsCount.get()
      } else {
        0L
      }
      val lastBlocked = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        SafeCallScreeningService.lastBlockedNumber ?: ""
      } else {
        ""
      }
      mapOf(
        "blockedCallsCount" to blockedCount,
        "lastBlockedNumber" to lastBlocked
      )
    }

    AsyncFunction("isNotificationGuardEnabledAsync") {
      val context = appContext.reactContext ?: return@AsyncFunction false
      val flat = Settings.Secure.getString(context.contentResolver, "enabled_notification_listeners").orEmpty()
      val cn = ComponentName(context, SafeNotificationListenerService::class.java).flattenToString()
      flat.contains(cn) || flat.contains(SafeNotificationListenerService::class.java.name)
    }

    AsyncFunction("openNotificationGuardSettingsAsync") {
      val context = appContext.reactContext ?: return@AsyncFunction false
      val intent = Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS).apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
      }
      context.startActivity(intent)
      true
    }

    AsyncFunction("getRecentNotificationAlertsAsync") {
      SafeNotificationListenerService.getRecentAlerts()
    }

    AsyncFunction("clearNotificationAlertsAsync") {
      SafeNotificationListenerService.clearAlerts()
      true
    }
  }

  private fun getPackageSha256(pm: PackageManager, pkg: String): String {
    return try {
      val sigBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES)
        info.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
      } else {
        @Suppress("DEPRECATION")
        val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES)
        @Suppress("DEPRECATION")
        info.signatures?.firstOrNull()?.toByteArray()
      }
      if (sigBytes == null) return ""
      val digest = MessageDigest.getInstance("SHA-256").digest(sigBytes)
      digest.joinToString("") { "%02x".format(it) }
    } catch (_: Exception) {
      ""
    }
  }

  private fun countDangerousPermissions(pm: PackageManager, pkg: String): Int {
    val sensitive = setOf(
      "android.permission.READ_SMS",
      "android.permission.RECEIVE_SMS",
      "android.permission.READ_CALL_LOG",
      "android.permission.READ_CONTACTS",
      "android.permission.SYSTEM_ALERT_WINDOW",
      "android.permission.ACCESS_FINE_LOCATION",
      "android.permission.RECORD_AUDIO",
      "android.permission.CAMERA"
    )
    return try {
      val info = pm.getPackageInfo(pkg, PackageManager.GET_PERMISSIONS)
      info.requestedPermissions?.count { sensitive.contains(it) } ?: 0
    } catch (_: Exception) {
      0
    }
  }

  private fun drawableToBase64(drawable: Drawable): String {
    val size = 48
    val bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
    var scaled: Bitmap? = null
    return try {
      val canvas = Canvas(bitmap)
      if (drawable is BitmapDrawable && drawable.bitmap != null) {
        scaled = Bitmap.createScaledBitmap(drawable.bitmap, size, size, true)
        canvas.drawBitmap(scaled, 0f, 0f, null)
      } else {
        drawable.setBounds(0, 0, size, size)
        drawable.draw(canvas)
      }
      val stream = ByteArrayOutputStream()
      val format = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
        Bitmap.CompressFormat.WEBP_LOSSY
      } else {
        @Suppress("DEPRECATION")
        Bitmap.CompressFormat.WEBP
      }
      bitmap.compress(format, 70, stream)
      Base64.encodeToString(stream.toByteArray(), Base64.NO_WRAP)
    } finally {
      if (scaled != null && scaled !== (drawable as? BitmapDrawable)?.bitmap && !scaled.isRecycled) {
        scaled.recycle()
      }
      if (!bitmap.isRecycled) {
        bitmap.recycle()
      }
    }
  }
}
