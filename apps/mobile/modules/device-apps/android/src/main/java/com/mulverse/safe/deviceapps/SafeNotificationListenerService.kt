package com.mulverse.safe.deviceapps

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import java.util.concurrent.ConcurrentLinkedDeque

data class ScannedNotificationItem(
  val id: String,
  val packageName: String,
  val title: String,
  val text: String,
  val timestamp: Long,
  val suspicious: Boolean
)

class SafeNotificationListenerService : NotificationListenerService() {
  companion object {
    private val MONITORED_PACKAGES = setOf(
      "com.whatsapp",
      "com.whatsapp.w4b",
      "org.telegram.messenger",
      "com.google.android.apps.messaging",
      "com.samsung.android.messaging"
    )

    private val SUSPICIOUS_TERMS = listOf(
      "anydesk", "teamviewer", "otp", "http://", "https://",
      "تحويل", "حسابك", "إيقاف", "الرابط", "كود", "سري", "بنك",
      "urgent", "verify", "suspended", "bank", "transfer"
    )

    private val recentItems = ConcurrentLinkedDeque<ScannedNotificationItem>()

    fun getRecentAlerts(): List<Map<String, Any>> {
      return recentItems.map { item ->
        mapOf(
          "id" to item.id,
          "packageName" to item.packageName,
          "title" to item.title,
          "text" to item.text,
          "timestamp" to item.timestamp,
          "suspicious" to item.suspicious
        )
      }
    }

    fun clearAlerts() {
      recentItems.clear()
    }
  }

  override fun onNotificationPosted(sbn: StatusBarNotification?) {
    if (sbn == null) return
    val pkg = sbn.packageName ?: return
    if (!MONITORED_PACKAGES.contains(pkg)) return

    val extras = sbn.notification?.extras ?: return
    val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString()?.trim().orEmpty()
    val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()?.trim().orEmpty()
    if (text.length < 5) return

    val combinedLower = "$title $text".lowercase()
    val suspicious = SUSPICIOUS_TERMS.any { combinedLower.contains(it) }

    recentItems.addFirst(
      ScannedNotificationItem(
        id = "${sbn.key}:${sbn.postTime}",
        packageName = pkg,
        title = title,
        text = text,
        timestamp = sbn.postTime,
        suspicious = suspicious
      )
    )
    while (recentItems.size > 30) {
      recentItems.pollLast()
    }
  }
}
