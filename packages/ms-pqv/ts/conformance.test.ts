import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import {
  Argon2Profiles,
  KemFamily,
  Suites,
  bytesToHex,
  decodeAccountSecretKey,
  decodeRecoverySecret,
  deriveVaultKeys,
  encodeAccountSecretKey,
  encodeRecoverySecret,
  hexToBytes,
  initMsPqv,
  inspectEnvelope,
  kemGenerate,
  kemPublicFromSecret,
  kemRecipientId,
  openDeviceLocal,
  openKem,
  openPortable,
  openRecovery,
  openStreamKemTwoPass,
  openStreamSymTwoPass,
  openSym,
  openVaultPayload,
  randomBytes,
  sealKem,
  sealPortable,
  sealStreamSym,
  sealSym,
  sealVaultPayload,
  shamirCombine,
  shamirCombineCodes,
  shamirDecodeShareCode,
  shamirEncodeShareCode,
  shamirShareCommitment,
  shamirSplit,
  sigGenerate,
  sigSign,
  sigVerify,
} from "./index.ts";

const vectors = JSON.parse(
  readFileSync(
    new URL("../vectors/ms_pqv_v1_vectors.json", import.meta.url),
    "utf8",
  ),
);

beforeAll(async () => {
  await initMsPqv();
});

describe("@mulverse/ms-pqv WASM Cross-Language Conformance", () => {
  test("rejects non-hex strings strictly in hexToBytes", () => {
    expect(() => hexToBytes("zzzz")).toThrow();
    expect(() => hexToBytes("012")).toThrow();
    expect(() => hexToBytes("0x12")).toThrow();
    expect(bytesToHex(hexToBytes("deadBEEF"))).toBe("deadbeef");
  });

  test("verifies deterministic KEM/Sig keys and opens all Python/OpenSSL MQN1 vectors", () => {
    const xwMqd1 = hexToBytes(vectors.keys.kem_xwing.mqd1);
    expect(bytesToHex(kemPublicFromSecret(xwMqd1))).toBe(
      vectors.keys.kem_xwing.mqk1,
    );
    expect(
      bytesToHex(kemRecipientId(hexToBytes(vectors.keys.kem_xwing.mqk1))),
    ).toBe(vectors.keys.kem_xwing.rid);

    for (const c of vectors.mqn1_sym) {
      const pt = openSym(hexToBytes(c.sym_key), hexToBytes(c.envelope), {
        expectedKeyId: hexToBytes(c.key_id),
        aad: hexToBytes(c.aad),
      });
      expect(bytesToHex(pt)).toBe(c.plaintext);
      const info = inspectEnvelope(hexToBytes(c.envelope));
      expect(info.mode).toBe("sym");
      expect(info.suite_id).toBe(c.suite_id);
      expect(info.bucket_padded).toBe(c.bucket_padding);
    }

    for (const c of vectors.mqn1_kem) {
      const pt = openKem(hexToBytes(c.mqd1), hexToBytes(c.envelope), {
        aad: hexToBytes(c.aad),
      });
      expect(bytesToHex(pt)).toBe(c.plaintext);
    }
  });

  test("verifies all MQG1 mandatory hybrid signatures and fresh WASM sign/verify", () => {
    for (const c of vectors.mqg1) {
      const meta = sigVerify(
        hexToBytes(c.mqv1),
        hexToBytes(c.signature),
        hexToBytes(c.payload),
        {
          expectedDomain: c.domain_purpose,
          nowUnix: c.verify_now_unix ?? undefined,
          requireTimeBounds: c.not_before !== null,
          expectedNonce: c.nonce ? hexToBytes(c.nonce) : undefined,
          minCounter: c.counter ?? undefined,
        },
      );
      expect(meta.domain_purpose).toBe(c.domain_purpose);
      expect(meta.suite_id).toBe(c.suite_id);
    }

    const fresh = sigGenerate(Suites.MQG1_ED25519_MLDSA87);
    const payload = new TextEncoder().encode("wasm-hybrid-sig-payload");
    const sig = sigSign(fresh.signingBlob, payload, {
      domainPurpose: "legacy.policy.manifest",
      counter: 5,
    });
    const meta = sigVerify(
      fresh.verificationBlob,
      sig,
      payload,
      { expectedDomain: "legacy.policy.manifest", minCounter: 5 },
      "high_assurance",
    );
    expect(meta.counter).toBe(5);
  });

  test("verifies MQP1 VaultRootBundle, printable codes, Portable/Local/Recovery", () => {
    const vrb = vectors.mqp1.vault_root_bundle;
    const derived = deriveVaultKeys(
      hexToBytes(vrb.vault_id),
      vrb.key_version,
      hexToBytes(vrb.vault_root_key),
    );
    expect(bytesToHex(derived.vaultItemKey)).toBe(vrb.derived_item_key);
    expect(bytesToHex(derived.vaultItemKeyId)).toBe(vrb.derived_item_key_id);
    expect(bytesToHex(derived.vaultStreamKey)).toBe(vrb.derived_stream_key);
    expect(bytesToHex(derived.identityMqv1)).toBe(vrb.derived_identity_mqv1);
    expect(bytesToHex(derived.userKemMqk1)).toBe(vrb.derived_user_kem_mqk1);

    const codes = vectors.mqp1.printable_codes;
    expect(encodeAccountSecretKey(hexToBytes(codes.ask_hex))).toBe(
      codes.ask_code,
    );
    expect(bytesToHex(decodeAccountSecretKey(codes.ask_code))).toBe(
      codes.ask_hex,
    );
    expect(encodeRecoverySecret(hexToBytes(codes.recovery_hex))).toBe(
      codes.recovery_code,
    );
    expect(bytesToHex(decodeRecoverySecret(codes.recovery_code))).toBe(
      codes.recovery_hex,
    );

    const pa = vectors.mqp1.portable_with_ask;
    expect(
      bytesToHex(
        openPortable(pa.password, hexToBytes(pa.blob), {
          accountSecretKey: hexToBytes(pa.account_secret_key),
          aad: hexToBytes(pa.aad),
          policy: "mulverse_vault",
        }),
      ),
    ).toBe(pa.plaintext);

    const dl = vectors.mqp1.device_local;
    expect(
      bytesToHex(
        openDeviceLocal(hexToBytes(dl.device_pepper), hexToBytes(dl.blob), {
          expectedDeviceId: hexToBytes(dl.device_id),
          unlockSecret: hexToBytes(dl.unlock_secret),
          aad: hexToBytes(dl.aad),
        }),
      ),
    ).toBe(dl.plaintext);

    const rc = vectors.mqp1.recovery;
    expect(
      bytesToHex(
        openRecovery(hexToBytes(rc.recovery_secret), hexToBytes(rc.blob), {
          expectedRecoveryId: hexToBytes(rc.recovery_id),
          aad: hexToBytes(rc.aad),
        }),
      ),
    ).toBe(rc.plaintext);
  });

  test("verifies MQC1 streaming, automatic 64 KiB vault handoff, and MQH1 Shamir 2-of-3", () => {
    const kc = vectors.mqc1.kem_case;
    const decKem = openStreamKemTwoPass(
      hexToBytes(kc.mqd1),
      hexToBytes(kc.stream_blob),
      {
        aad: hexToBytes(kc.aad),
      },
    );
    expect(decKem.length).toBe(kc.plaintext_len);

    // Automatic vault handoff (> 65,532 B -> MQC1)
    const ik = randomBytes(32);
    const sk = randomBytes(32);
    const kid = randomBytes(8);
    const big = randomBytes(70_000);
    const wrappedBig = sealVaultPayload(
      ik,
      sk,
      kid,
      big,
      new TextEncoder().encode("att=1"),
    );
    expect(new TextDecoder().decode(wrappedBig.slice(0, 4))).toBe("MQC1");
    expect(
      openVaultPayload(ik, sk, wrappedBig, {
        expectedKeyId: kid,
        aad: new TextEncoder().encode("att=1"),
        policy: "mulverse_vault",
      }),
    ).toEqual(big);

    // MQH1 conformance & fresh 2-of-3 split/combine
    const sh = vectors.mqh1_shamir;
    const blobs = sh.shares.map((s: { mqh1: string }) => hexToBytes(s.mqh1));
    expect(bytesToHex(shamirCombine([blobs[0], blobs[2]]))).toBe(sh.secret);
    expect(bytesToHex(shamirShareCommitment(blobs[0]))).toBe(
      sh.shares[0].commitment,
    );
    expect(shamirEncodeShareCode(blobs[0])).toBe(sh.shares[0].printable_code);
    expect(bytesToHex(shamirDecodeShareCode(sh.shares[0].printable_code))).toBe(
      sh.shares[0].mqh1,
    );

    const freshSec = randomBytes(32);
    const freshShares = shamirSplit(freshSec, 2, 3);
    expect(
      shamirCombineCodes([
        freshShares[0]!.printableCode,
        freshShares[1]!.printableCode,
      ]),
    ).toEqual(freshSec);
  });

  test("enforces all 14 negative/attack vectors identically in WASM", () => {
    const sym0Key = hexToBytes(vectors.mqn1_sym[0].sym_key);
    const kem0Mqd1 = hexToBytes(vectors.mqn1_kem[0].mqd1);
    const stream0Key = hexToBytes(vectors.mqc1.sym_cases[0].sym_key);
    const mqg0 = vectors.mqg1[0];
    const pa = vectors.mqp1.portable_with_ask;
    const pna = vectors.mqp1.portable_without_ask;

    for (const neg of vectors.negative_vectors) {
      let caught = "";
      try {
        switch (neg.target) {
          case "mqn1_sym":
            openSym(sym0Key, hexToBytes(neg.blob), {
              aad: neg.aad ? hexToBytes(neg.aad) : new Uint8Array(),
            });
            break;
          case "mqn1_sym_vault_policy":
            openSym(sym0Key, hexToBytes(neg.blob), {
              aad: hexToBytes(neg.aad),
              policy: "mulverse_vault",
            });
            break;
          case "mqn1_kem_high_assurance":
            openKem(kem0Mqd1, hexToBytes(neg.blob), {
              aad: hexToBytes(neg.aad),
              policy: "high_assurance",
            });
            break;
          case "mqg1":
            sigVerify(
              hexToBytes(mqg0.mqv1),
              hexToBytes(neg.signature),
              hexToBytes(mqg0.payload),
              { expectedDomain: mqg0.domain_purpose },
            );
            break;
          case "mqg1_high_assurance":
            sigVerify(
              hexToBytes(mqg0.mqv1),
              hexToBytes(neg.signature),
              hexToBytes(mqg0.payload),
              { expectedDomain: mqg0.domain_purpose },
              "high_assurance",
            );
            break;
          case "mqp1_portable":
            openPortable(pa.password, hexToBytes(neg.blob), {
              accountSecretKey: hexToBytes(pa.account_secret_key),
              aad: hexToBytes(pa.aad),
            });
            break;
          case "mqp1_portable_vault_policy":
            openPortable(pna.password, hexToBytes(neg.blob), {
              aad: hexToBytes(pna.aad),
              policy: "mulverse_vault",
            });
            break;
          case "mqc1_sym":
            openStreamSymTwoPass(stream0Key, hexToBytes(neg.blob), {
              aad: hexToBytes(neg.aad),
            });
            break;
          default:
            throw new Error(`Unhandled target ${neg.target}`);
        }
      } catch (err) {
        caught = String(err);
      }
      expect(caught.startsWith(neg.expected_error)).toBe(true);
    }

    // Quick round-trip smoke on fresh keys
    const kp = kemGenerate(KemFamily.CompositeMax);
    const msg = new TextEncoder().encode("high-assurance-wasm");
    const env = sealKem(kp.publicBlob, msg, {
      suiteId: Suites.MQN1_COMPOSITE1024_XCHACHA20,
      bucketPadding: true,
    });
    expect(openKem(kp.secretBlob, env, { policy: "high_assurance" })).toEqual(
      msg,
    );

    const p = sealPortable("Strong-WASM-Pass!", msg, {
      accountSecretKey: randomBytes(32),
      profile: Argon2Profiles.MOBILE_STANDARD,
    });
    expect(p.length).toBeGreaterThan(256);

    const sk = randomBytes(32);
    const kid = randomBytes(8);
    const st = sealStreamSym(sk, kid, msg, { chunkSize: 16_384 });
    expect(openStreamSymTwoPass(sk, st, { expectedKeyId: kid })).toEqual(msg);
  });
});
