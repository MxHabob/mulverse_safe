package com.mulverse.safe.deviceapps

import android.content.Context
import android.os.Build
import android.telecom.Call
import android.telecom.CallScreeningService
import androidx.annotation.RequiresApi
import org.json.JSONArray
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong

@RequiresApi(Build.VERSION_CODES.Q)
class SafeCallScreeningService : CallScreeningService() {
  companion object {
    private const val PREFS = "safe_call_shield"
    private const val KEY_PREFIXES = "blocked_prefixes"
    private const val KEY_NUMBERS = "blocked_numbers"

    val blockedCallsCount = AtomicLong(0)

    @Volatile
    var lastBlockedNumber: String? = null

    private val blockedPrefixes = ConcurrentHashMap.newKeySet<String>()
    private val blockedNumbers = ConcurrentHashMap.newKeySet<String>()

    fun syncRules(context: Context, prefixesJson: String, numbersJson: String) {
      blockedPrefixes.clear()
      blockedNumbers.clear()
      try {
        val pArr = JSONArray(prefixesJson)
        for (i in 0 until pArr.length()) {
          val p = pArr.optString(i).trim()
          if (p.isNotEmpty()) blockedPrefixes.add(p)
        }
      } catch (_: Exception) {
      }
      try {
        val nArr = JSONArray(numbersJson)
        for (i in 0 until nArr.length()) {
          val n = nArr.optString(i).trim()
          if (n.isNotEmpty()) blockedNumbers.add(n)
        }
      } catch (_: Exception) {
      }
      context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        .putString(KEY_PREFIXES, prefixesJson)
        .putString(KEY_NUMBERS, numbersJson)
        .apply()
    }

    private fun ensureLoaded(context: Context) {
      if (blockedPrefixes.isNotEmpty() || blockedNumbers.isNotEmpty()) return
      val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
      val pJson = prefs.getString(KEY_PREFIXES, "[]") ?: "[]"
      val nJson = prefs.getString(KEY_NUMBERS, "[]") ?: "[]"
      syncRules(context, pJson, nJson)
    }
  }

  override fun onScreenCall(callDetails: Call.Details) {
    ensureLoaded(applicationContext)
    val rawNumber = callDetails.handle?.schemeSpecificPart?.trim().orEmpty()
    val normalized = rawNumber.replace(Regex("[\\s\\-()]"), "")

    val isBlocked = normalized.isNotEmpty() && (
      blockedNumbers.contains(normalized) ||
        blockedPrefixes.any { normalized.startsWith(it) }
      )

    if (isBlocked) {
      blockedCallsCount.incrementAndGet()
      lastBlockedNumber = normalized
      respondToCall(
        callDetails,
        CallResponse.Builder()
          .setDisallowCall(true)
          .setRejectCall(true)
          .setSkipCallLog(false)
          .setSkipNotification(true)
          .build()
      )
    } else {
      respondToCall(
        callDetails,
        CallResponse.Builder()
          .setDisallowCall(false)
          .build()
      )
    }
  }
}
