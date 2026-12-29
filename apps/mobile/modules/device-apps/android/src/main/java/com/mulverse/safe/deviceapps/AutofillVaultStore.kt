package com.mulverse.safe.deviceapps

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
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
  private const val KEY_PAYLOAD = "encrypted_credentials_v1"
  private const val KEYSTORE_ALIAS = "mulverse_safe_autofill_aes"
  private const val AES_MODE = "AES/GCM/NoPadding"

  private fun getOrCreateKey(): SecretKey {
    val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    val existing = keyStore.getKey(KEYSTORE_ALIAS, null) as? SecretKey
    if (existing != null) return existing

    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    generator.init(
      KeyGenParameterSpec.Builder(
        KEYSTORE_ALIAS,
        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
      )
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        .build(),
    )
    return generator.generateKey()
  }

  private fun encrypt(plain: String): String {
    val cipher = Cipher.getInstance(AES_MODE)
    cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
    val iv = cipher.iv
    val ciphertext = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
    return "${Base64.encodeToString(iv, Base64.NO_WRAP)}:${Base64.encodeToString(ciphertext, Base64.NO_WRAP)}"
  }

  private fun decrypt(encoded: String): String? {
    val parts = encoded.split(":")
    if (parts.size != 2) return null
    val iv = Base64.decode(parts[0], Base64.NO_WRAP)
    val ciphertext = Base64.decode(parts[1], Base64.NO_WRAP)
    val cipher = Cipher.getInstance(AES_MODE)
    cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(128, iv))
    return String(cipher.doFinal(ciphertext), Charsets.UTF_8)
  }

  @Synchronized
  fun saveCredentialsJson(context: Context, jsonArrayString: String) {
    val encrypted = encrypt(jsonArrayString)
    context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
      .edit()
      .putString(KEY_PAYLOAD, encrypted)
      .apply()
  }

  @Synchronized
  fun loadAll(context: Context): List<AutofillCredentialEntry> {
    val raw = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
      .getString(KEY_PAYLOAD, null) ?: return emptyList()
    val decrypted = runCatching { decrypt(raw) }.getOrNull() ?: return emptyList()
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
    return list
  }

  fun findMatches(
    context: Context,
    packageName: String?,
    webDomain: String?,
  ): List<AutofillCredentialEntry> {
    val all = loadAll(context)
    if (all.isEmpty()) return emptyList()
    val pkg = packageName?.lowercase().orEmpty()
    val host = webDomain?.lowercase()?.removePrefix("www.").orEmpty()

    val exact = all.filter { entry ->
      val d = entry.domain.lowercase().removePrefix("www.")
      val s = entry.service.lowercase()
      (host.isNotEmpty() && d.isNotEmpty() && (host.contains(d) || d.contains(host))) ||
        (pkg.isNotEmpty() && ((d.isNotEmpty() && pkg == d) || (s.length >= 3 && pkg.contains(s))))
    }
    return if (exact.isNotEmpty()) exact else all.take(5)
  }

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
