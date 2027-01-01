import ExpoModulesCore
import Foundation

public class MsPqvNativeModule: Module {
  private func fromB64(_ input: String) throws -> Data {
    guard let data = Data(base64Encoded: input) else {
      throw NSError(domain: "MsPqvNative", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid base64 input"])
    }
    return data
  }

  private func parsePolicy(_ name: String) throws -> FfiPolicy {
    switch name {
    case "standard": return .standard
    case "high_assurance": return .highAssurance
    case "mulverse_vault": return .mulverseVault
    default:
      throw NSError(
        domain: "MsPqvNative",
        code: 2,
        userInfo: [NSLocalizedDescriptionKey: "Unknown MS-PQV policy profile: \(name)"]
      )
    }
  }

  private func toUInt8(_ value: Int, _ field: String) throws -> UInt8 {
    guard let out = UInt8(exactly: value) else {
      throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(field) out of u8 range: \(value)"])
    }
    return out
  }

  private func toUInt16(_ value: Int, _ field: String) throws -> UInt16 {
    guard let out = UInt16(exactly: value) else {
      throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(field) out of u16 range: \(value)"])
    }
    return out
  }

  private func toUInt32(_ value: Int, _ field: String) throws -> UInt32 {
    guard let out = UInt32(exactly: value) else {
      throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(field) out of u32 range: \(value)"])
    }
    return out
  }

  private func toUInt64(_ value: Double, _ field: String) throws -> UInt64 {
    guard value.isFinite, value >= 0, value.rounded(.towardZero) == value, value <= Double(UInt64.max) else {
      throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(field) must be a non-negative integer u64: \(value)"])
    }
    return UInt64(value)
  }

  private func isCFBoolean(_ number: NSNumber) -> Bool {
    return CFGetTypeID(number) == CFBooleanGetTypeID()
  }

  private func optString(_ dict: [String: Any], _ key: String) -> String? {
    guard let value = dict[key], !(value is NSNull) else { return nil }
    return value as? String
  }

  private func optBool(_ dict: [String: Any], _ key: String) -> Bool? {
    guard let value = dict[key], !(value is NSNull) else { return nil }
    if let b = value as? Bool { return b }
    if let num = value as? NSNumber, isCFBoolean(num) { return num.boolValue }
    return nil
  }

  private func optInt(_ dict: [String: Any], _ key: String) throws -> Int? {
    guard let value = dict[key], !(value is NSNull) else { return nil }
    if value is Bool {
      throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be an integer, got boolean"])
    }
    if let i = value as? Int { return i }
    if let num = value as? NSNumber {
      if isCFBoolean(num) {
        throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be an integer, got boolean"])
      }
      let d = num.doubleValue
      guard d.isFinite, d.rounded(.towardZero) == d, d >= Double(Int.min), d <= Double(Int.max) else {
        throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be an exact integer: \(d)"])
      }
      return Int(d)
    }
    if let d = value as? Double {
      guard d.isFinite, d.rounded(.towardZero) == d, d >= Double(Int.min), d <= Double(Int.max) else {
        throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be an exact integer: \(d)"])
      }
      return Int(d)
    }
    throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be an integer"])
  }

  private func optUInt64(_ dict: [String: Any], _ key: String) throws -> UInt64? {
    guard let value = dict[key], !(value is NSNull) else { return nil }
    if value is Bool {
      throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be a non-negative integer u64, got boolean"])
    }
    if let i = value as? Int {
      guard i >= 0 else {
        throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be a non-negative integer u64: \(i)"])
      }
      return UInt64(i)
    }
    if let num = value as? NSNumber {
      if isCFBoolean(num) {
        throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be a non-negative integer u64, got boolean"])
      }
      return try toUInt64(num.doubleValue, key)
    }
    if let d = value as? Double {
      return try toUInt64(d, key)
    }
    throw NSError(domain: "MsPqvNative", code: 3, userInfo: [NSLocalizedDescriptionKey: "\(key) must be a non-negative integer u64"])
  }

  public func definition() -> ModuleDefinition {
    Name("MsPqvNative")

    AsyncFunction("kemGenerate") { (family: Int) -> [String: String] in
      let kp = try ffiKemGenerate(family: try toUInt8(family, "family"))
      return [
        "publicBlobB64": kp.publicBlob.base64EncodedString(),
        "secretBlobB64": kp.secretBlob.base64EncodedString(),
        "recipientIdB64": kp.recipientId.base64EncodedString(),
      ]
    }

    AsyncFunction("sealKem") { (recipientMqk1B64: String, plaintextB64: String, aadB64: String, suiteId: Int, bucketPadding: Bool) -> String in
      let out = try ffiSealKem(
        recipientMqk1: try fromB64(recipientMqk1B64),
        plaintext: try fromB64(plaintextB64),
        aad: try fromB64(aadB64),
        suiteId: try toUInt16(suiteId, "suiteId"),
        bucketPadding: bucketPadding
      )
      return out.base64EncodedString()
    }

    AsyncFunction("openKem") { (secretMqd1B64: String, envelopeB64: String, aadB64: String, policy: String) -> String in
      let out = try ffiOpenKem(
        secretMqd1: try fromB64(secretMqd1B64),
        envelope: try fromB64(envelopeB64),
        aad: try fromB64(aadB64),
        policy: try parsePolicy(policy)
      )
      return out.base64EncodedString()
    }

    AsyncFunction("sealSym") { (symKeyB64: String, keyIdB64: String, plaintextB64: String, aadB64: String, suiteId: Int, bucketPadding: Bool) -> String in
      let out = try ffiSealSym(
        symKey: try fromB64(symKeyB64),
        keyId: try fromB64(keyIdB64),
        plaintext: try fromB64(plaintextB64),
        aad: try fromB64(aadB64),
        suiteId: try toUInt16(suiteId, "suiteId"),
        bucketPadding: bucketPadding
      )
      return out.base64EncodedString()
    }

    AsyncFunction("openSym") { (symKeyB64: String, envelopeB64: String, expectedKeyIdB64: String?, aadB64: String, policy: String) -> String in
      let expKid = try expectedKeyIdB64.map { try fromB64($0) }
      let out = try ffiOpenSym(
        symKey: try fromB64(symKeyB64),
        envelope: try fromB64(envelopeB64),
        expectedKeyId: expKid,
        aad: try fromB64(aadB64),
        policy: try parsePolicy(policy)
      )
      return out.base64EncodedString()
    }

    AsyncFunction("sigGenerate") { (suiteId: Int) -> [String: String] in
      let kp = try ffiSigGenerate(suiteId: try toUInt16(suiteId, "suiteId"))
      return [
        "signingBlobB64": kp.signingBlob.base64EncodedString(),
        "verificationBlobB64": kp.verificationBlob.base64EncodedString(),
        "keyIdB64": kp.keyId.base64EncodedString(),
      ]
    }

    AsyncFunction("sigSign") { (mqs1B64: String, payloadB64: String, domainPurpose: String, notBefore: Double?, expiresAt: Double?, nonceB64: String?, counter: Double?) -> String in
      let opts = FfiSignOptions(
        domainPurpose: domainPurpose,
        notBefore: try notBefore.map { try toUInt64($0, "notBefore") },
        expiresAt: try expiresAt.map { try toUInt64($0, "expiresAt") },
        nonce: try nonceB64.map { try fromB64($0) },
        counter: try counter.map { try toUInt64($0, "counter") }
      )
      let sig = try ffiSigSign(mqs1Blob: try fromB64(mqs1B64), payload: try fromB64(payloadB64), options: opts)
      return sig.base64EncodedString()
    }

    AsyncFunction("sigVerify") { (mqv1B64: String, signatureB64: String, payloadB64: String, options: [String: Any], policy: String) -> [String: Any] in
      let expectedDomain = optString(options, "expectedDomain") ?? ""
      let nowUnix = try optUInt64(options, "nowUnix")
      let maxClockSkewSecs = try optUInt64(options, "maxClockSkewSecs") ?? 300
      let requireTimeBounds = optBool(options, "requireTimeBounds") ?? false
      let expectedNonceB64 = optString(options, "expectedNonceB64")
      let minCounter = try optUInt64(options, "minCounter")
      let ctx = FfiVerifyContext(
        expectedDomain: expectedDomain,
        nowUnix: nowUnix,
        maxClockSkewSecs: maxClockSkewSecs,
        requireTimeBounds: requireTimeBounds,
        allowUncheckedTimeBounds: false,
        expectedNonce: try expectedNonceB64.map { try fromB64($0) },
        minCounter: minCounter
      )
      let meta = try ffiSigVerify(
        mqv1Blob: try fromB64(mqv1B64),
        signature: try fromB64(signatureB64),
        payload: try fromB64(payloadB64),
        ctx: ctx,
        policy: try parsePolicy(policy)
      )
      let counterValue: Any = meta.counter.map { Double($0) } ?? NSNull()
      return [
        "suiteId": Int(meta.suiteId),
        "keyIdB64": meta.keyId.base64EncodedString(),
        "domainPurpose": meta.domainPurpose,
        "counter": counterValue,
      ]
    }

    AsyncFunction("sealPortable") { (passwordUtf8: String, plaintextB64: String, askB64: String?, aadB64: String, options: [String: Any]) -> String in
      let suiteId = try optInt(options, "suiteId") ?? 0
      let memoryKib = try optInt(options, "memoryKib") ?? 65536
      let timeCost = try optInt(options, "timeCost") ?? 3
      let parallelism = try optInt(options, "parallelism") ?? 1
      let bucketPadding = optBool(options, "bucketPadding") ?? true
      let profile = FfiArgon2Profile(
        memoryKib: try toUInt32(memoryKib, "memoryKib"),
        timeCost: try toUInt32(timeCost, "timeCost"),
        parallelism: try toUInt32(parallelism, "parallelism")
      )
      let out = try ffiSealPortable(
        password: Data(passwordUtf8.utf8),
        plaintext: try fromB64(plaintextB64),
        accountSecretKey: try askB64.map { try fromB64($0) },
        aad: try fromB64(aadB64),
        suiteId: try toUInt16(suiteId, "suiteId"),
        profile: profile,
        bucketPadding: bucketPadding
      )
      return out.base64EncodedString()
    }

    AsyncFunction("openPortable") { (passwordUtf8: String, blobB64: String, askB64: String?, aadB64: String, policy: String) -> String in
      let out = try ffiOpenPortable(
        password: Data(passwordUtf8.utf8),
        blob: try fromB64(blobB64),
        accountSecretKey: try askB64.map { try fromB64($0) },
        aad: try fromB64(aadB64),
        policy: try parsePolicy(policy)
      )
      return out.base64EncodedString()
    }

    AsyncFunction("sealFileSym") { (symKeyB64: String, keyIdB64: String, srcPath: String, dstPath: String, aadB64: String, suiteId: Int, chunkSize: Int) -> Double in
      let n = try ffiSealFileSym(
        symKey: try fromB64(symKeyB64),
        keyId: try fromB64(keyIdB64),
        srcPath: srcPath,
        dstPath: dstPath,
        aad: try fromB64(aadB64),
        suiteId: try toUInt16(suiteId, "suiteId"),
        chunkSize: try toUInt32(chunkSize, "chunkSize")
      )
      return Double(n)
    }

    AsyncFunction("openFileSymTransactional") { (symKeyB64: String, srcPath: String, destPath: String, expectedKeyIdB64: String?, aadB64: String, policy: String) -> Double in
      let n = try ffiOpenFileSymTransactional(
        symKey: try fromB64(symKeyB64),
        srcPath: srcPath,
        destPath: destPath,
        expectedKeyId: try expectedKeyIdB64.map { try fromB64($0) },
        aad: try fromB64(aadB64),
        policy: try parsePolicy(policy)
      )
      return Double(n)
    }

    AsyncFunction("shamirSplit") { (secretB64: String, threshold: Int, totalShares: Int) -> [[String: Any]] in
      let items = try ffiShamirSplit(secret: try fromB64(secretB64), threshold: try toUInt8(threshold, "threshold"), totalShares: try toUInt8(totalShares, "totalShares"))
      return items.map { item in
        [
          "index": Int(item.index),
          "mqh1BlobB64": item.mqh1Blob.base64EncodedString(),
          "commitmentB64": item.commitment.base64EncodedString(),
          "printableCode": item.printableCode,
        ]
      }
    }

    AsyncFunction("shamirCombineCodes") { (codes: [String]) -> String in
      try ffiShamirCombineCodes(codes: codes).base64EncodedString()
    }

    AsyncFunction("shamirShareCommitment") { (mqh1BlobB64: String) -> String in
      try ffiShamirCommitment(mqh1Blob: try fromB64(mqh1BlobB64)).base64EncodedString()
    }

    AsyncFunction("deriveVaultKeys") { (vaultIdB64: String, keyVersion: Int, vaultRootKeyB64: String, sigSuiteId: Int, kemFamily: Int) -> [String: String] in
      let derived = try ffiDeriveVaultKeys(
        vaultId: try fromB64(vaultIdB64),
        keyVersion: try toUInt32(keyVersion, "keyVersion"),
        vaultRootKey: try fromB64(vaultRootKeyB64),
        sigSuiteId: try toUInt16(sigSuiteId, "sigSuiteId"),
        kemFamily: try toUInt8(kemFamily, "kemFamily")
      )
      return [
        "vaultItemKeyB64": derived.vaultItemKey.base64EncodedString(),
        "vaultItemKeyIdB64": derived.vaultItemKeyId.base64EncodedString(),
        "vaultStreamKeyB64": derived.vaultStreamKey.base64EncodedString(),
        "identitySigningBlobB64": derived.identitySigningBlob.base64EncodedString(),
        "identityVerificationBlobB64": derived.identityVerificationBlob.base64EncodedString(),
        "userKemSecretBlobB64": derived.userKemSecretBlob.base64EncodedString(),
        "userKemPublicBlobB64": derived.userKemPublicBlob.base64EncodedString(),
      ]
    }

    AsyncFunction("sealVaultPayload") { (itemKeyB64: String, streamKeyB64: String, keyIdB64: String, plaintextB64: String, aadB64: String) -> String in
      let out = try ffiSealVaultPayload(
        itemKey: try fromB64(itemKeyB64),
        streamKey: try fromB64(streamKeyB64),
        keyId: try fromB64(keyIdB64),
        plaintext: try fromB64(plaintextB64),
        aad: try fromB64(aadB64)
      )
      return out.base64EncodedString()
    }

    AsyncFunction("openVaultPayload") { (itemKeyB64: String, streamKeyB64: String, blobB64: String, expectedKeyIdB64: String?, aadB64: String, policy: String) -> String in
      let out = try ffiOpenVaultPayload(
        itemKey: try fromB64(itemKeyB64),
        streamKey: try fromB64(streamKeyB64),
        blob: try fromB64(blobB64),
        expectedKeyId: try expectedKeyIdB64.map { try fromB64($0) },
        aad: try fromB64(aadB64),
        policy: try parsePolicy(policy)
      )
      return out.base64EncodedString()
    }
  }
}
