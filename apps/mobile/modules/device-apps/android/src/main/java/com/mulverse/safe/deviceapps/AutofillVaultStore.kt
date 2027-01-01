package com.mulverse.safe.deviceapps

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class AutofillCredentialEntry(
  val id: String,
  val service: String,
  val domain: String,
  val username: String,
  val password: String,
)

object AutofillVaultStore {
  private const val PREFS_NAME = "mulverse_safe_autofill_store"
  private const val KEY_PAYLOAD = "encrypted_credentials_v2"
  private const val KEY_PAYLOAD_LEGACY_V1 = "encrypted_credentials_v1"
  private const val KEYSTORE_ALIAS = "mulverse_safe_autofill_aes"
  private const val AES_MODE = "AES/GCM/NoPadding"
  private val STORE_AAD = "mulverse-safe|android-autofill-store|v2".toByteArray(Charsets.UTF_8)

  private var cachedEntries: List<AutofillCredentialEntry>? = null

  private fun buildKeySpec(useStrongBox: Boolean): KeyGenParameterSpec {
    val builder = KeyGenParameterSpec.Builder(
      KEYSTORE_ALIAS,
      KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
    )
      .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
      .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
      .setRandomizedEncryptionRequired(true)
      .setKeySize(256)
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      builder.setUnlockedDeviceRequired(true)
      if (useStrongBox) {
        builder.setIsStrongBoxBacked(true)
      }
    }
    return builder.build()
  }

  private fun getOrCreateKey(): SecretKey {
    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val existing = keyStore.getKey(KEYSTORE_ALIAS, null) as? SecretKey
    if (existing != null) return existing

    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try {
        generator.init(buildKeySpec(useStrongBox = true))
        return generator.generateKey()
      } catch (_: StrongBoxUnavailableException) {
        // Fall back to standard TEE-backed Keystore on devices without StrongBox.
      }
    }
    generator.init(buildKeySpec(useStrongBox = false))
    return generator.generateKey()
  }

  private fun encrypt(plain: String): String {
    val cipher = Cipher.getInstance(AES_MODE)
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
    cipher.updateAAD(STORE_AAD)
    val iv = cipher.iv
    val ciphertext = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
    return "${Base64.encodeToString(iv, Base64.NO_WRAP)}:${Base64.encodeToString(ciphertext, Base64.NO_WRAP)}"
  }

  private fun decrypt(encoded: String, withAad: Boolean): String? {
    val parts = encoded.split(":")
    if (parts.size != 2) return null
    val iv = Base64.decode(parts[0], Base64.NO_WRAP)
    val ciphertext = Base64.decode(parts[1], Base64.NO_WRAP)
    val cipher = Cipher.getInstance(AES_MODE)
    cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
    if (withAad) {
      cipher.updateAAD(STORE_AAD)
    }
    return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
  }

  @Synchronized
  fun saveCredentialsJson(context: Context, jsonArrayString: String) {
    val encrypted = encrypt(jsonArrayString)
    context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
      .edit()
      .putString(KEY_PAYLOAD, encrypted)
      .remove(KEY_PAYLOAD_LEGACY_V1)
      .apply()
    cachedEntries = null
  }

  @Synchronized
  fun clear(context: Context) {
    cachedEntries = null
    context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
      .edit()
      .remove(KEY_PAYLOAD)
      .remove(KEY_PAYLOAD_LEGACY_V1)
      .apply()
  }

  @Synchronized
  fun loadAll(context: Context): List<AutofillCredentialEntry> {
    cachedEntries?.let { return it }
    val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    val rawV2 = prefs.getString(KEY_PAYLOAD, null)
    val decrypted = if (rawV2 != null) {
      runCatching { decrypt(rawV2, withAad = true) }.getOrNull()
    } else {
      // Read-only upgrade path for pre-v2 store (re-encrypts with AAD on next write)
      val rawV1 = prefs.getString(KEY_PAYLOAD_LEGACY_V1, null) ?: return emptyList()
      runCatching { decrypt(rawV1, withAad = false) }.getOrNull()
    } ?: return emptyList()

    val arr = runCatching { JSONArray(decrypted) }.getOrNull() ?: return emptyList()
    val list = ArrayList<AutofillCredentialEntry>(arr.length())
    for (i in 0 until arr.length()) {
      val obj = arr.optJSONObject(i) ?: continue
      val username = obj.optString("username")
      val password = obj.optString("password")
      if (username.isBlank() || password.isBlank()) continue
      list.add(
        AutofillCredentialEntry(
          id = obj.optString("id"),
          service = obj.optString("service").ifBlank { obj.optString("domain") },
          domain = obj.optString("domain"),
          username = username,
          password = password,
        ),
      )
    }
    cachedEntries = list
    return list
  }

  private fun normalizeHost(raw: String?): String {
    val cleaned = raw?.trim()?.lowercase()?.removePrefix("https://")?.removePrefix("http://")
      ?.substringBefore("/")?.substringBefore(":")?.removePrefix("www.").orEmpty()
    return cleaned
  }

  private fun hostMatches(targetHost: String, storedDomain: String): Boolean {
    if (targetHost.isEmpty() || storedDomain.isEmpty()) return false
    // Exact normalized host match only — prevents wildcard subdomain or phishing-host leaks.
    return targetHost == storedDomain
  }

  @Synchronized
  fun findMatches(
    context: Context,
    packageName: String?,
    webDomain: String?,
  ): List<AutofillCredentialEntry> {
    val all = loadAll(context)
    if (all.isEmpty()) return emptyList()
    val pkg = packageName?.trim()?.lowercase().orEmpty()
    val host = normalizeHost(webDomain)
    if (pkg.isEmpty() && host.isEmpty()) return emptyList()

    // SECURITY FIX: NEVER fall back to `all.take(5)` on no match, and when webDomain
    // is present NEVER match by browser packageName.
    return all.filter { entry ->
      val d = normalizeHost(entry.domain)
      if (host.isNotEmpty()) {
        hostMatches(host, d)
      } else {
        pkg.isNotEmpty() && d.isNotEmpty() && pkg == d
      }
    }
  }

  @Synchronized
  fun upsert(context: Context, service: String, domain: String, username: String, password: String) {
    val existing = loadAll(context).toMutableList()
    existing.removeAll { it.username == username && it.domain == domain }
    existing.add(0, AutofillCredentialEntry("af-${System.currentTimeMillis()}", service, domain, username, password))
    val arr = JSONArray()
    for (item in existing) {
      arr.put(
        JSONObject().apply {
          put("id", item.id)
          put("service", item.service)
          put("domain", item.domain)
          put("username", item.username)
          put("password", item.password)
        },
      )
    }
    saveCredentialsJson(context, arr.toString())
  }
}
