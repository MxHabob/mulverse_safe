import ExpoModulesCore
import Foundation

public class MsPqvNativeModule: Module {
  private func fromB64(_ input: String) throws -> Data {
    guard let data = Data(base64Encoded: input) else {
      throw NSError(domain: "MsPqvNative", code: 1, userInfo: [NSLocalizedDescriptionKey: "Invalid base64 input"])
    }
    return data
  }

  private func parsePolicy(_ name: String) -> FfiPolicy {
    switch name {
    case "high_assurance": return .highAssurance
    case "mulverse_vault": return .mulverseVault
    default: return .standard
    }
  }

  public func definition() -> ModuleDefinition {
    Name("MsPqvNative")

    AsyncFunction("kemGenerate") { (family: Int) -> [String: String] in
      let kp = try ffiKemGenerate(family: UInt8(family))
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
        suiteId: UInt16(suiteId),
        bucketPadding: bucketPadding
      )
      return out.base64EncodedString()
    }

    AsyncFunction("openKem") { (secretMqd1B64: String, envelopeB64: String, aadB64: String, policy: String) -> String in
      let out = try ffiOpenKem(
        secretMqd1: try fromB64(secretMqd1B64),
        envelope: try fromB64(envelopeB64),
        aad: try fromB64(aadB64),
        policy: parsePolicy(policy)
      )
      return out.base64EncodedString()
    }

    AsyncFunction("sealSym") { (symKeyB64: String, keyIdB64: String, plaintextB64: String, aadB64: String, suiteId: Int, bucketPadding: Bool) -> String in
      let out = try ffiSealSym(
        symKey: try fromB64(symKeyB64),
        keyId: try fromB64(keyIdB64),
        plaintext: try fromB64(plaintextB64),
        aad: try fromB64(aadB64),
        suiteId: UInt16(suiteId),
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
        policy: parsePolicy(policy)
      )
      return out.base64EncodedString()
    }

    AsyncFunction("sigGenerate") { (suiteId: Int) -> [String: String] in
      let kp = try ffiSigGenerate(suiteId: UInt16(suiteId))
      return [
        "signingBlobB64": kp.signingBlob.base64EncodedString(),
        "verificationBlobB64": kp.verificationBlob.base64EncodedString(),
        "keyIdB64": kp.keyId.base64EncodedString(),
      ]
    }

    AsyncFunction("sigSign") { (mqs1B64: String, payloadB64: String, domainPurpose: String, notBefore: Double?, expiresAt: Double?, nonceB64: String?, counter: Double?) -> String in
      let opts = FfiSignOptions(
        domainPurpose: domainPurpose,
        notBefore: notBefore.map { UInt64($0) },
        expiresAt: expiresAt.map { UInt64($0) },
        nonce: try nonceB64.map { try fromB64($0) },
        counter: counter.map { UInt64($0) }
      )
      let sig = try ffiSigSign(mqs1Blob: try fromB64(mqs1B64), payload: try fromB64(payloadB64), options: opts)
      return sig.base64EncodedString()
    }

    AsyncFunction("sigVerify") { (mqv1B64: String, signatureB64: String, payloadB64: String, expectedDomain: String, nowUnix: Double?, maxClockSkewSecs: Double, requireTimeBounds: Bool, expectedNonceB64: String?, minCounter: Double?, policy: String) -> [String: Any] in
      let ctx = FfiVerifyContext(
        expectedDomain: expectedDomain,
        nowUnix: nowUnix.map { UInt64($0) },
        maxClockSkewSecs: UInt64(maxClockSkewSecs),
        requireTimeBounds: requireTimeBounds,
        allowUncheckedTimeBounds: false,
        expectedNonce: try expectedNonceB64.map { try fromB64($0) },
        minCounter: minCounter.map { UInt64($0) }
      )
      let meta = try ffiSigVerify(
        mqv1Blob: try fromB64(mqv1B64),
        signature: try fromB64(signatureB64),
        payload: try fromB64(payloadB64),
        ctx: ctx,
        policy: parsePolicy(policy)
      )
      var result: [String: Any] = [
        "suiteId": Int(meta.suiteId),
        "keyIdB64": meta.keyId.base64EncodedString(),
        "domainPurpose": meta.domainPurpose,
      ]
      if let ctr = meta.counter {
        result["counter"] = Double(ctr)
      }
      return result
    }

    AsyncFunction("sealPortable") { (passwordUtf8: String, plaintextB64: String, askB64: String?, aadB64: String, suiteId: Int, memoryKib: Int, timeCost: Int, parallelism: Int, bucketPadding: Bool) -> String in
      let profile = FfiArgon2Profile(
        memoryKib: UInt32(memoryKib),
        timeCost: UInt32(timeCost),
        parallelism: UInt32(parallelism)
      )
      let out = try ffiSealPortable(
        password: Data(passwordUtf8.utf8),
        plaintext: try fromB64(plaintextB64),
        accountSecretKey: try askB64.map { try fromB64($0) },
        aad: try fromB64(aadB64),
        suiteId: UInt16(suiteId),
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
        policy: parsePolicy(policy)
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
        suiteId: UInt16(suiteId),
        chunkSize: UInt32(chunkSize)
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
        policy: parsePolicy(policy)
      )
      return Double(n)
    }

    AsyncFunction("shamirSplit") { (secretB64: String, threshold: Int, totalShares: Int) -> [[String: Any]] in
      let items = try ffiShamirSplit(secret: try fromB64(secretB64), threshold: UInt8(threshold), totalShares: UInt8(totalShares))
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
  }
}
