package com.mulverse.mspqv

import android.util.Base64
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import uniffi.ms_pqv_ffi.FfiArgon2Profile
import uniffi.ms_pqv_ffi.FfiPolicy
import uniffi.ms_pqv_ffi.FfiSignOptions
import uniffi.ms_pqv_ffi.FfiVerifyContext
import uniffi.ms_pqv_ffi.ffiDeriveVaultKeys
import uniffi.ms_pqv_ffi.ffiKemGenerate
import uniffi.ms_pqv_ffi.ffiOpenVaultPayload
import uniffi.ms_pqv_ffi.ffiOpenFileSymTransactional
import uniffi.ms_pqv_ffi.ffiOpenKem
import uniffi.ms_pqv_ffi.ffiOpenPortable
import uniffi.ms_pqv_ffi.ffiOpenSym
import uniffi.ms_pqv_ffi.ffiSealFileSym
import uniffi.ms_pqv_ffi.ffiSealKem
import uniffi.ms_pqv_ffi.ffiSealPortable
import uniffi.ms_pqv_ffi.ffiSealSym
import uniffi.ms_pqv_ffi.ffiSealVaultPayload
import uniffi.ms_pqv_ffi.ffiShamirCombineCodes
import uniffi.ms_pqv_ffi.ffiShamirCommitment
import uniffi.ms_pqv_ffi.ffiShamirSplit
import uniffi.ms_pqv_ffi.ffiSigGenerate
import uniffi.ms_pqv_ffi.ffiSigSign
import uniffi.ms_pqv_ffi.ffiSigVerify

class MsPqvNativeModule : Module() {
  private fun fromB64(input: String): ByteArray = Base64.decode(input, Base64.DEFAULT)
  private fun toB64(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

  private fun parsePolicy(name: String): FfiPolicy = when (name) {
    "standard" -> FfiPolicy.STANDARD
    "high_assurance" -> FfiPolicy.HIGH_ASSURANCE
    "mulverse_vault" -> FfiPolicy.MULVERSE_VAULT
    else -> throw IllegalArgumentException("Unknown MS-PQV policy profile: $name")
  }

  private fun toU8(value: Int, field: String): UByte {
    if (value !in 0..0xFF) {
      throw IllegalArgumentException("$field out of u8 range: $value")
    }
    return value.toUByte()
  }

  private fun toU16(value: Int, field: String): UShort {
    if (value !in 0..0xFFFF) {
      throw IllegalArgumentException("$field out of u16 range: $value")
    }
    return value.toUShort()
  }

  private fun toU32(value: Int, field: String): UInt {
    if (value < 0) {
      throw IllegalArgumentException("$field must be non-negative u32: $value")
    }
    return value.toUInt()
  }

  private fun toU64(value: Double, field: String): ULong {
    if (!value.isFinite() || value < 0.0 || value % 1.0 != 0.0 || value > 9007199254740991.0) {
      throw IllegalArgumentException("$field must be a safe non-negative integer u64: $value")
    }
    return value.toLong().toULong()
  }

  override fun definition() = ModuleDefinition {
    Name("MsPqvNative")

    AsyncFunction("kemGenerate") { family: Int ->
      val kp = ffiKemGenerate(toU8(family, "family"))
      mapOf(
        "publicBlobB64" to toB64(kp.publicBlob),
        "secretBlobB64" to toB64(kp.secretBlob),
        "recipientIdB64" to toB64(kp.recipientId),
      )
    }

    AsyncFunction("sealKem") { recipientMqk1B64: String, plaintextB64: String, aadB64: String, suiteId: Int, bucketPadding: Boolean ->
      val out = ffiSealKem(
        fromB64(recipientMqk1B64),
        fromB64(plaintextB64),
        fromB64(aadB64),
        toU16(suiteId, "suiteId"),
        bucketPadding,
      )
      toB64(out)
    }

    AsyncFunction("openKem") { secretMqd1B64: String, envelopeB64: String, aadB64: String, policy: String ->
      val out = ffiOpenKem(
        fromB64(secretMqd1B64),
        fromB64(envelopeB64),
        fromB64(aadB64),
        parsePolicy(policy),
      )
      toB64(out)
    }

    AsyncFunction("sealSym") { symKeyB64: String, keyIdB64: String, plaintextB64: String, aadB64: String, suiteId: Int, bucketPadding: Boolean ->
      val out = ffiSealSym(
        fromB64(symKeyB64),
        fromB64(keyIdB64),
        fromB64(plaintextB64),
        fromB64(aadB64),
        toU16(suiteId, "suiteId"),
        bucketPadding,
      )
      toB64(out)
    }

    AsyncFunction("openSym") { symKeyB64: String, envelopeB64: String, expectedKeyIdB64: String?, aadB64: String, policy: String ->
      val out = ffiOpenSym(
        fromB64(symKeyB64),
        fromB64(envelopeB64),
        expectedKeyIdB64?.let { fromB64(it) },
        fromB64(aadB64),
        parsePolicy(policy),
      )
      toB64(out)
    }

    AsyncFunction("sigGenerate") { suiteId: Int ->
      val kp = ffiSigGenerate(toU16(suiteId, "suiteId"))
      mapOf(
        "signingBlobB64" to toB64(kp.signingBlob),
        "verificationBlobB64" to toB64(kp.verificationBlob),
        "keyIdB64" to toB64(kp.keyId),
      )
    }

    AsyncFunction("sigSign") { mqs1B64: String, payloadB64: String, domainPurpose: String, notBefore: Double?, expiresAt: Double?, nonceB64: String?, counter: Double? ->
      val opts = FfiSignOptions(
        domainPurpose = domainPurpose,
        notBefore = notBefore?.let { toU64(it, "notBefore") },
        expiresAt = expiresAt?.let { toU64(it, "expiresAt") },
        nonce = nonceB64?.let { fromB64(it) },
        counter = counter?.let { toU64(it, "counter") },
      )
      toB64(ffiSigSign(fromB64(mqs1B64), fromB64(payloadB64), opts))
    }

    AsyncFunction("sigVerify") { mqv1B64: String, signatureB64: String, payloadB64: String, options: Map<String, Any?>, policy: String ->
      val expectedDomain = options["expectedDomain"] as? String ?: ""
      val nowUnix = (options["nowUnix"] as? Number)?.toLong()?.toULong()
      val maxClockSkewSecs = (options["maxClockSkewSecs"] as? Number)?.toLong()?.toULong() ?: 300uL
      val requireTimeBounds = options["requireTimeBounds"] as? Boolean ?: false
      val expectedNonceB64 = options["expectedNonceB64"] as? String
      val minCounter = (options["minCounter"] as? Number)?.toLong()?.toULong()
      val ctx = FfiVerifyContext(
        expectedDomain = expectedDomain,
        nowUnix = nowUnix,
        maxClockSkewSecs = maxClockSkewSecs,
        requireTimeBounds = requireTimeBounds,
        allowUncheckedTimeBounds = false,
        expectedNonce = expectedNonceB64?.let { fromB64(it) },
        minCounter = minCounter,
      )
      val meta = ffiSigVerify(
        fromB64(mqv1B64),
        fromB64(signatureB64),
        fromB64(payloadB64),
        ctx,
        parsePolicy(policy),
      )
      mapOf(
        "suiteId" to meta.suiteId.toInt(),
        "keyIdB64" to toB64(meta.keyId),
        "domainPurpose" to meta.domainPurpose,
        "counter" to meta.counter?.toLong()?.toDouble(),
      )
    }

    AsyncFunction("sealPortable") { passwordUtf8: String, plaintextB64: String, askB64: String?, aadB64: String, options: Map<String, Any?> ->
      val suiteId = (options["suiteId"] as? Number)?.toInt() ?: 0
      val memoryKib = (options["memoryKib"] as? Number)?.toInt() ?: 65536
      val timeCost = (options["timeCost"] as? Number)?.toInt() ?: 3
      val parallelism = (options["parallelism"] as? Number)?.toInt() ?: 1
      val bucketPadding = options["bucketPadding"] as? Boolean ?: true
      val profile = FfiArgon2Profile(
        memoryKib = toU32(memoryKib, "memoryKib"),
        timeCost = toU32(timeCost, "timeCost"),
        parallelism = toU32(parallelism, "parallelism"),
      )
      val out = ffiSealPortable(
        passwordUtf8.toByteArray(Charsets.UTF_8),
        fromB64(plaintextB64),
        askB64?.let { fromB64(it) },
        fromB64(aadB64),
        toU16(suiteId, "suiteId"),
        profile,
        bucketPadding,
      )
      toB64(out)
    }

    AsyncFunction("openPortable") { passwordUtf8: String, blobB64: String, askB64: String?, aadB64: String, policy: String ->
      val out = ffiOpenPortable(
        passwordUtf8.toByteArray(Charsets.UTF_8),
        fromB64(blobB64),
        askB64?.let { fromB64(it) },
        fromB64(aadB64),
        parsePolicy(policy),
      )
      toB64(out)
    }

    AsyncFunction("sealFileSym") { symKeyB64: String, keyIdB64: String, srcPath: String, dstPath: String, aadB64: String, suiteId: Int, chunkSize: Int ->
      ffiSealFileSym(
        fromB64(symKeyB64),
        fromB64(keyIdB64),
        srcPath,
        dstPath,
        fromB64(aadB64),
        toU16(suiteId, "suiteId"),
        toU32(chunkSize, "chunkSize"),
      ).toDouble()
    }

    AsyncFunction("openFileSymTransactional") { symKeyB64: String, srcPath: String, destPath: String, expectedKeyIdB64: String?, aadB64: String, policy: String ->
      ffiOpenFileSymTransactional(
        fromB64(symKeyB64),
        srcPath,
        destPath,
        expectedKeyIdB64?.let { fromB64(it) },
        fromB64(aadB64),
        parsePolicy(policy),
      ).toDouble()
    }

    AsyncFunction("shamirSplit") { secretB64: String, threshold: Int, totalShares: Int ->
      ffiShamirSplit(fromB64(secretB64), toU8(threshold, "threshold"), toU8(totalShares, "totalShares")).map { item ->
        mapOf(
          "index" to item.index.toInt(),
          "mqh1BlobB64" to toB64(item.mqh1Blob),
          "commitmentB64" to toB64(item.commitment),
          "printableCode" to item.printableCode,
        )
      }
    }

    AsyncFunction("shamirCombineCodes") { codes: List<String> ->
      toB64(ffiShamirCombineCodes(codes))
    }

    AsyncFunction("shamirShareCommitment") { mqh1BlobB64: String ->
      toB64(ffiShamirCommitment(fromB64(mqh1BlobB64)))
    }

    AsyncFunction("deriveVaultKeys") { vaultIdB64: String, keyVersion: Int, vaultRootKeyB64: String, sigSuiteId: Int, kemFamily: Int ->
      val derived = ffiDeriveVaultKeys(
        fromB64(vaultIdB64),
        toU32(keyVersion, "keyVersion"),
        fromB64(vaultRootKeyB64),
        toU16(sigSuiteId, "sigSuiteId"),
        toU8(kemFamily, "kemFamily"),
      )
      mapOf(
        "vaultItemKeyB64" to toB64(derived.vaultItemKey),
        "vaultItemKeyIdB64" to toB64(derived.vaultItemKeyId),
        "vaultStreamKeyB64" to toB64(derived.vaultStreamKey),
        "identitySigningBlobB64" to toB64(derived.identitySigningBlob),
        "identityVerificationBlobB64" to toB64(derived.identityVerificationBlob),
        "userKemSecretBlobB64" to toB64(derived.userKemSecretBlob),
        "userKemPublicBlobB64" to toB64(derived.userKemPublicBlob),
      )
    }

    AsyncFunction("sealVaultPayload") { itemKeyB64: String, streamKeyB64: String, keyIdB64: String, plaintextB64: String, aadB64: String ->
      toB64(
        ffiSealVaultPayload(
          fromB64(itemKeyB64),
          fromB64(streamKeyB64),
          fromB64(keyIdB64),
          fromB64(plaintextB64),
          fromB64(aadB64),
        ),
      )
    }

    AsyncFunction("openVaultPayload") { itemKeyB64: String, streamKeyB64: String, blobB64: String, expectedKeyIdB64: String?, aadB64: String, policy: String ->
      toB64(
        ffiOpenVaultPayload(
          fromB64(itemKeyB64),
          fromB64(streamKeyB64),
          fromB64(blobB64),
          expectedKeyIdB64?.let { fromB64(it) },
          fromB64(aadB64),
          parsePolicy(policy),
        ),
      )
    }
  }
}
