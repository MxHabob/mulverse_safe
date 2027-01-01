#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::PathBuf;

#[cfg(feature = "testkit")]
use ms_pqv_core::Argon2Profile;
use ms_pqv_core::{
    Error, HybridKem, HybridSigner, KemFamily, LocalPolicy, PROFILE_MOBILE_STANDARD, SignOptions,
    StreamKey, VaultRootBundle, VerifyContext,
    envelope::{self, FLAG_BUCKET_PADDED},
    kdf::{sha256, sha512},
    kem::{self, XWING_CT_LEN, XWING_PK_LEN},
    padding::{BUCKETS, MAX_BUCKET_PLAINTEXT, bucket_pad, bucket_unpad},
    password, shamir, signing, streaming, suites,
};
use serde::Deserialize;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("vectors")
}

fn dehex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in test vector")
}

fn dehex_arr<const N: usize>(s: &str) -> [u8; N] {
    dehex(s).try_into().expect("exact hex length")
}

/// Exact replica of `generate_vectors.py`'s `det_bytes(label, length)`.
fn det_bytes(label: &str, length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 64);
    let mut counter = 0u64;
    while out.len() < length {
        let input = format!("MS-PQV-V1-VECTOR|{label}|{counter}");
        out.extend_from_slice(&sha512(input.as_bytes()));
        counter += 1;
    }
    out.truncate(length);
    out
}

// ===========================================================================
// 1. Official CFRG X-Wing draft-11 Appendix C KATs
// ===========================================================================

#[derive(Deserialize)]
struct XWingVector {
    seed: String,
    pk: String,
    #[allow(dead_code)]
    eseed: String,
    ct: String,
    ss: String,
}

#[test]
fn test_official_xwing_draft11_kats() {
    let raw = std::fs::read_to_string(vectors_dir().join("xwing_v1.json"))
        .expect("read vectors/xwing_v1.json");
    let vecs: Vec<XWingVector> = serde_json::from_str(&raw).expect("parse xwing_v1.json");
    assert_eq!(vecs.len(), 3);

    for (i, v) in vecs.iter().enumerate() {
        let seed: [u8; 32] = dehex_arr(&v.seed);
        let expected_pk: [u8; XWING_PK_LEN] = dehex_arr(&v.pk);
        let expected_ct: [u8; XWING_CT_LEN] = dehex_arr(&v.ct);
        let expected_ss: [u8; 32] = dehex_arr(&v.ss);

        // Key derivation byte-for-byte
        let derived_pk = kem::xwing_public_from_seed(&seed);
        assert_eq!(derived_pk, expected_pk, "X-Wing vector {i} pk mismatch");

        // Decapsulation byte-for-byte
        let decapped_ss = kem::xwing_decapsulate_raw(&seed, &expected_ct).expect("xwing decap");
        assert_eq!(
            *decapped_ss, expected_ss,
            "X-Wing vector {i} decap ss mismatch"
        );

        // Deterministic encapsulation byte-for-byte under testkit
        #[cfg(feature = "testkit")]
        {
            let eseed: [u8; 64] = dehex_arr(&v.eseed);
            let (ct, ss) =
                ms_pqv_core::testkit::xwing_encapsulate_raw_deterministic(&expected_pk, &eseed)
                    .expect("xwing deterministic encap");
            assert_eq!(ct, expected_ct, "X-Wing vector {i} encap ct mismatch");
            assert_eq!(*ss, expected_ss, "X-Wing vector {i} encap ss mismatch");
        }
    }
}

// ===========================================================================
// 2. Full MS-PQV v1 Cross-Language Conformance Vectors (Byte-for-Byte!)
// ===========================================================================

#[test]
fn test_ms_pqv_v1_conformance_vectors_full() {
    let raw = std::fs::read_to_string(vectors_dir().join("ms_pqv_v1_vectors.json"))
        .expect("read vectors/ms_pqv_v1_vectors.json");
    let v: serde_json::Value = serde_json::from_str(&raw).expect("parse ms_pqv_v1_vectors.json");

    // --- 2.1 Keys (MQK1/MQD1 & MQV1/MQS1) ---
    let keys = &v["keys"];
    let kem_xwing =
        HybridKem::from_secret_blob(&dehex(keys["kem_xwing"]["mqd1"].as_str().unwrap()))
            .expect("parse xwing mqd1");
    assert_eq!(
        kem_xwing.public_blob(),
        dehex(keys["kem_xwing"]["mqk1"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        kem_xwing.recipient_id(),
        dehex_arr::<8>(keys["kem_xwing"]["rid"].as_str().unwrap())
    );

    let kem_comp =
        HybridKem::from_secret_blob(&dehex(keys["kem_composite_max"]["mqd1"].as_str().unwrap()))
            .expect("parse composite mqd1");
    assert_eq!(
        kem_comp.public_blob(),
        dehex(keys["kem_composite_max"]["mqk1"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        kem_comp.recipient_id(),
        dehex_arr::<8>(keys["kem_composite_max"]["rid"].as_str().unwrap())
    );

    let signer65 =
        HybridSigner::from_signing_blob(&dehex(keys["sig_mldsa65"]["mqs1"].as_str().unwrap()))
            .expect("parse sig65 mqs1");
    assert_eq!(
        signer65.verification_blob(),
        dehex(keys["sig_mldsa65"]["mqv1"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        signer65.key_id(),
        dehex_arr::<16>(keys["sig_mldsa65"]["key_id"].as_str().unwrap())
    );

    let signer87 =
        HybridSigner::from_signing_blob(&dehex(keys["sig_mldsa87"]["mqs1"].as_str().unwrap()))
            .expect("parse sig87 mqs1");
    assert_eq!(
        signer87.verification_blob(),
        dehex(keys["sig_mldsa87"]["mqv1"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        signer87.key_id(),
        dehex_arr::<16>(keys["sig_mldsa87"]["key_id"].as_str().unwrap())
    );

    // --- 2.2 MQN1-Sym (open + byte-for-byte reproduction) ---
    let policy = LocalPolicy::standard();
    for case in v["mqn1_sym"].as_array().unwrap() {
        let sym_key: [u8; 32] = dehex_arr(case["sym_key"].as_str().unwrap());
        let key_id: [u8; 8] = dehex_arr(case["key_id"].as_str().unwrap());
        let aad = dehex(case["aad"].as_str().unwrap());
        let expected_pt = dehex(case["plaintext"].as_str().unwrap());
        let env_bytes = dehex(case["envelope"].as_str().unwrap());

        let opened = envelope::open_sym(&sym_key, &env_bytes, Some(&key_id), &aad, &policy)
            .expect("open MQN1-Sym vector");
        assert_eq!(opened.as_slice(), expected_pt.as_slice());

        #[cfg(feature = "testkit")]
        {
            let suite_id = case["suite_id"].as_u64().unwrap() as u16;
            let padded = case["bucket_padding"].as_bool().unwrap();
            let salt: [u8; 32] = dehex_arr(case["salt"].as_str().unwrap());
            let reproduced = ms_pqv_core::testkit::deterministic_seal_sym(
                &sym_key,
                &key_id,
                &expected_pt,
                salt,
                &aad,
                suite_id,
                padded,
            )
            .expect("reproduce MQN1-Sym vector");
            assert_eq!(
                reproduced, env_bytes,
                "MQN1-Sym byte mismatch on {}",
                case["id"]
            );
        }
    }

    // --- 2.3 MQN1-KEM (open all 4 suites) ---
    for case in v["mqn1_kem"].as_array().unwrap() {
        let priv_kem = HybridKem::from_secret_blob(&dehex(case["mqd1"].as_str().unwrap()))
            .expect("parse mqd1");
        let aad = dehex(case["aad"].as_str().unwrap());
        let expected_pt = dehex(case["plaintext"].as_str().unwrap());
        let env_bytes = dehex(case["envelope"].as_str().unwrap());
        let opened =
            envelope::open_kem(&priv_kem, &env_bytes, &aad, &policy).expect("open MQN1-KEM vector");
        assert_eq!(opened.as_slice(), expected_pt.as_slice());
    }

    // --- 2.4 MQG1 (verify all 4 Python/OpenSSL hybrid signatures + fresh Rust sign/verify) ---
    for case in v["mqg1"].as_array().unwrap() {
        let mqv1 = dehex(case["mqv1"].as_str().unwrap());
        let mqs1 = dehex(case["mqs1"].as_str().unwrap());
        let sig = dehex(case["signature"].as_str().unwrap());
        let payload = dehex(case["payload"].as_str().unwrap());
        let domain = case["domain_purpose"].as_str().unwrap();
        let nb = case["not_before"].as_u64();
        let exp = case["expires_at"].as_u64();
        let nonce = case["nonce"].as_str().map(dehex_arr::<16>);
        let ctr = case["counter"].as_u64();
        let now_unix = case["verify_now_unix"].as_u64();

        let ctx = VerifyContext {
            expected_domain: domain,
            now_unix,
            max_clock_skew_secs: 0,
            require_time_bounds: nb.is_some(),
            allow_unchecked_time_bounds: false,
            expected_nonce: nonce,
            min_counter: ctr,
        };
        let meta = signing::verify(&mqv1, &sig, &payload, &ctx, &policy)
            .expect("verify Python/OpenSSL MQG1 vector");
        assert_eq!(meta.domain_purpose, domain);
        assert_eq!(meta.not_before, nb);
        assert_eq!(meta.expires_at, exp);
        assert_eq!(meta.nonce, nonce);
        assert_eq!(meta.counter, ctr);

        // Fresh hedged Rust signature also verifies under the same context
        let signer = HybridSigner::from_signing_blob(&mqs1).expect("load mqs1");
        let opts = SignOptions {
            domain_purpose: domain,
            not_before: nb,
            expires_at: exp,
            nonce,
            counter: ctr,
        };
        let rust_sig = signer.sign(&payload, &opts).expect("rust sign");
        signing::verify(&mqv1, &rust_sig, &payload, &ctx, &policy).expect("verify rust sig");
    }

    // --- 2.5 MQP1 (VaultRootBundle, Printable Codes, Portable/Local/Recovery) ---
    let mqp1 = &v["mqp1"];
    let vrb_v = &mqp1["vault_root_bundle"];
    let bundle = VaultRootBundle {
        vault_id: dehex_arr(vrb_v["vault_id"].as_str().unwrap()),
        key_version: vrb_v["key_version"].as_u64().unwrap() as u32,
        vault_root_key: dehex_arr(vrb_v["vault_root_key"].as_str().unwrap()),
    };
    let encoded_bundle = bundle.encode().expect("encode vrb");
    assert_eq!(
        encoded_bundle.as_slice(),
        dehex(vrb_v["encoded"].as_str().unwrap()).as_slice()
    );
    let decoded_bundle = VaultRootBundle::decode(&*encoded_bundle).expect("decode vrb");
    assert_eq!(decoded_bundle.vault_root_key, bundle.vault_root_key);

    let derived = password::derive_vault_keys(
        &bundle,
        suites::SUITE_MQG1_ED25519_MLDSA65,
        KemFamily::XWing,
    )
    .expect("derive vault keys");
    assert_eq!(
        derived.vault_item_key,
        dehex_arr::<32>(vrb_v["derived_item_key"].as_str().unwrap())
    );
    assert_eq!(
        derived.vault_item_key_id,
        dehex_arr::<8>(vrb_v["derived_item_key_id"].as_str().unwrap())
    );
    assert_eq!(
        derived.vault_stream_key,
        dehex_arr::<32>(vrb_v["derived_stream_key"].as_str().unwrap())
    );
    assert_eq!(
        derived.vault_identity_signer.signing_blob().as_slice(),
        dehex(vrb_v["derived_identity_mqs1"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        derived.vault_identity_signer.verification_blob(),
        dehex(vrb_v["derived_identity_mqv1"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        derived.user_kem.secret_blob().as_slice(),
        dehex(vrb_v["derived_user_kem_mqd1"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        derived.user_kem.public_blob(),
        dehex(vrb_v["derived_user_kem_mqk1"].as_str().unwrap()).as_slice()
    );

    // Printable codes (byte-for-byte + lowercase/whitespace tolerance)
    let codes = &mqp1["printable_codes"];
    let ask_raw: [u8; 32] = dehex_arr(codes["ask_hex"].as_str().unwrap());
    let ask_code_expected = codes["ask_code"].as_str().unwrap();
    assert_eq!(
        password::encode_account_secret_key(&ask_raw).as_str(),
        ask_code_expected
    );
    assert_eq!(
        *password::decode_account_secret_key(ask_code_expected).unwrap(),
        ask_raw
    );
    let messy_ask = ask_code_expected.to_lowercase().replace('-', " ");
    assert_eq!(
        *password::decode_account_secret_key(&messy_ask).unwrap(),
        ask_raw
    );

    let rec_raw: [u8; 32] = dehex_arr(codes["recovery_hex"].as_str().unwrap());
    let rec_code_expected = codes["recovery_code"].as_str().unwrap();
    assert_eq!(
        password::encode_recovery_secret(&rec_raw).as_str(),
        rec_code_expected
    );
    assert_eq!(
        *password::decode_recovery_secret(rec_code_expected).unwrap(),
        rec_raw
    );
    // Flipping the last Base32 char (even only the 2 unused trailing bits) MUST fail!
    let mut bad_last = rec_code_expected.to_owned();
    let replacement = if bad_last.ends_with('A') { 'B' } else { 'A' };
    bad_last.pop();
    bad_last.push(replacement);
    assert!(matches!(
        password::decode_recovery_secret(&bad_last),
        Err(Error::InvalidFormat(_))
    ));

    // Portable with ASK
    let pa = &mqp1["portable_with_ask"];
    let pa_pw = pa["password"].as_str().unwrap().as_bytes();
    let pa_ask: [u8; 32] = dehex_arr(pa["account_secret_key"].as_str().unwrap());
    let pa_aad = dehex(pa["aad"].as_str().unwrap());
    let pa_pt = dehex(pa["plaintext"].as_str().unwrap());
    let pa_blob = dehex(pa["blob"].as_str().unwrap());
    let opened_pa = password::open_portable(
        pa_pw,
        &pa_blob,
        Some(&pa_ask),
        &pa_aad,
        &LocalPolicy::mulverse_vault(),
    )
    .expect("open portable_with_ask");
    assert_eq!(opened_pa.as_slice(), pa_pt.as_slice());

    #[cfg(feature = "testkit")]
    {
        let prof = Argon2Profile {
            memory_kib: pa["memory_kib"].as_u64().unwrap() as u32,
            time_cost: pa["time_cost"].as_u64().unwrap() as u32,
            parallelism: pa["parallelism"].as_u64().unwrap() as u32,
        };
        let repro = ms_pqv_core::testkit::deterministic_seal_portable(
            pa_pw,
            &pa_pt,
            dehex_arr(pa["salt"].as_str().unwrap()),
            Some(&pa_ask),
            &pa_aad,
            pa["suite_id"].as_u64().unwrap() as u16,
            prof,
            pa["bucket_padding"].as_bool().unwrap(),
        )
        .expect("reproduce portable_with_ask");
        assert_eq!(repro, pa_blob);
    }

    // Portable without ASK
    let pna = &mqp1["portable_without_ask"];
    let pna_pw = pna["password"].as_str().unwrap().as_bytes();
    let pna_aad = dehex(pna["aad"].as_str().unwrap());
    let pna_pt = dehex(pna["plaintext"].as_str().unwrap());
    let pna_blob = dehex(pna["blob"].as_str().unwrap());
    let opened_pna = password::open_portable(pna_pw, &pna_blob, None, &pna_aad, &policy)
        .expect("open portable_without_ask");
    assert_eq!(opened_pna.as_slice(), pna_pt.as_slice());

    #[cfg(feature = "testkit")]
    {
        let prof = Argon2Profile {
            memory_kib: pna["memory_kib"].as_u64().unwrap() as u32,
            time_cost: pna["time_cost"].as_u64().unwrap() as u32,
            parallelism: pna["parallelism"].as_u64().unwrap() as u32,
        };
        let repro = ms_pqv_core::testkit::deterministic_seal_portable(
            pna_pw,
            &pna_pt,
            dehex_arr(pna["salt"].as_str().unwrap()),
            None,
            &pna_aad,
            pna["suite_id"].as_u64().unwrap() as u16,
            prof,
            pna["bucket_padding"].as_bool().unwrap(),
        )
        .expect("reproduce portable_without_ask");
        assert_eq!(repro, pna_blob);
    }

    // DeviceLocal
    let dl = &mqp1["device_local"];
    let dl_pep: [u8; 32] = dehex_arr(dl["device_pepper"].as_str().unwrap());
    let dl_id: [u8; 16] = dehex_arr(dl["device_id"].as_str().unwrap());
    let dl_us: [u8; 32] = dehex_arr(dl["unlock_secret"].as_str().unwrap());
    let dl_aad = dehex(dl["aad"].as_str().unwrap());
    let dl_pt = dehex(dl["plaintext"].as_str().unwrap());
    let dl_blob = dehex(dl["blob"].as_str().unwrap());
    let opened_dl = password::open_device_local(
        &dl_pep,
        &dl_blob,
        Some(&dl_id),
        Some(&dl_us),
        &dl_aad,
        &policy,
    )
    .expect("open device_local");
    assert_eq!(opened_dl.as_slice(), dl_pt.as_slice());

    #[cfg(feature = "testkit")]
    {
        let repro = ms_pqv_core::testkit::deterministic_seal_device_local(
            &dl_pep,
            &dl_id,
            &dl_pt,
            dehex_arr(dl["salt"].as_str().unwrap()),
            Some(&dl_us),
            &dl_aad,
            dl["suite_id"].as_u64().unwrap() as u16,
            dl["bucket_padding"].as_bool().unwrap(),
        )
        .expect("reproduce device_local");
        assert_eq!(repro, dl_blob);
    }

    // Recovery
    let rc = &mqp1["recovery"];
    let rc_sec: [u8; 32] = dehex_arr(rc["recovery_secret"].as_str().unwrap());
    let rc_id: [u8; 8] = dehex_arr(rc["recovery_id"].as_str().unwrap());
    let rc_aad = dehex(rc["aad"].as_str().unwrap());
    let rc_pt = dehex(rc["plaintext"].as_str().unwrap());
    let rc_blob = dehex(rc["blob"].as_str().unwrap());
    let opened_rc = password::open_recovery(&rc_sec, &rc_blob, Some(&rc_id), &rc_aad, &policy)
        .expect("open recovery");
    assert_eq!(opened_rc.as_slice(), rc_pt.as_slice());

    #[cfg(feature = "testkit")]
    {
        let repro = ms_pqv_core::testkit::deterministic_seal_recovery(
            &rc_sec,
            &rc_id,
            &rc_pt,
            dehex_arr(rc["salt"].as_str().unwrap()),
            &rc_aad,
            rc["suite_id"].as_u64().unwrap() as u16,
            rc["bucket_padding"].as_bool().unwrap(),
        )
        .expect("reproduce recovery");
        assert_eq!(repro, rc_blob);
    }

    // --- 2.6 MQC1 (Sym byte-for-byte + KEM cross-open) ---
    let mqc1 = &v["mqc1"];
    for case in mqc1["sym_cases"].as_array().unwrap() {
        let sym_key: [u8; 32] = dehex_arr(case["sym_key"].as_str().unwrap());
        let key_id: [u8; 8] = dehex_arr(case["key_id"].as_str().unwrap());
        let aad = dehex(case["aad"].as_str().unwrap());
        let expected_pt_sha: [u8; 32] = dehex_arr(case["plaintext_sha256"].as_str().unwrap());
        let pt_len = case["plaintext_len"].as_u64().unwrap() as usize;

        let pt = if let Some(pt_hex) = case["plaintext"].as_str() {
            dehex(pt_hex)
        } else {
            det_bytes(case["plaintext_gen_label"].as_str().unwrap(), pt_len)
        };
        assert_eq!(sha256(&pt), expected_pt_sha);

        if let Some(blob_hex) = case["stream_blob"].as_str() {
            let blob = dehex(blob_hex);
            let mut dec = Vec::new();
            let written = streaming::open_stream_two_pass(
                &StreamKey::Sym(&sym_key),
                &mut Cursor::new(&blob),
                &mut dec,
                Some(&key_id),
                &aad,
                &policy,
            )
            .expect("open small MQC1-Sym vector");
            assert_eq!(written as usize, pt.len());
            assert_eq!(dec, pt);
        }

        #[cfg(feature = "testkit")]
        {
            let suite_id = case["suite_id"].as_u64().unwrap() as u16;
            let chunk_size = case["chunk_size"].as_u64().unwrap() as u32;
            let stream_id: [u8; 16] = dehex_arr(case["stream_id"].as_str().unwrap());
            let salt: [u8; 32] = dehex_arr(case["salt"].as_str().unwrap());
            let expected_blob_sha: [u8; 32] =
                dehex_arr(case["stream_blob_sha256"].as_str().unwrap());

            let mut out = Vec::new();
            ms_pqv_core::testkit::deterministic_seal_stream_sym(
                &sym_key,
                &key_id,
                &mut Cursor::new(&pt),
                &mut out,
                stream_id,
                salt,
                &aad,
                suite_id,
                chunk_size,
            )
            .expect("reproduce MQC1-Sym vector");
            assert_eq!(
                sha256(&out),
                expected_blob_sha,
                "MQC1-Sym hash mismatch on {}",
                case["id"]
            );
            if let Some(blob_hex) = case["stream_blob"].as_str() {
                assert_eq!(out, dehex(blob_hex));
            }
            let mut dec = Vec::new();
            streaming::open_stream_two_pass(
                &StreamKey::Sym(&sym_key),
                &mut Cursor::new(&out),
                &mut dec,
                Some(&key_id),
                &aad,
                &policy,
            )
            .expect("open reproduced MQC1-Sym");
            assert_eq!(dec, pt);
        }
    }

    // MQC1-KEM (20 KiB X-Wing)
    let kc = &mqc1["kem_case"];
    let kc_kem = HybridKem::from_secret_blob(&dehex(kc["mqd1"].as_str().unwrap())).unwrap();
    let kc_blob = dehex(kc["stream_blob"].as_str().unwrap());
    let kc_aad = dehex(kc["aad"].as_str().unwrap());
    let mut kc_dec = Vec::new();
    let kc_len = streaming::open_stream_two_pass(
        &StreamKey::Kem(&kc_kem),
        &mut Cursor::new(&kc_blob),
        &mut kc_dec,
        None,
        &kc_aad,
        &policy,
    )
    .expect("open MQC1-KEM vector");
    assert_eq!(kc_len, kc["plaintext_len"].as_u64().unwrap());
    assert_eq!(
        sha256(&kc_dec),
        dehex_arr::<32>(kc["plaintext_sha256"].as_str().unwrap())
    );

    // --- 2.7 MQH1 Constant-Time Shamir GF(256) ---
    let sh = &v["mqh1_shamir"];
    let legacy_secret = dehex(sh["secret"].as_str().unwrap());
    let vec_shares: Vec<Vec<u8>> = sh["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| dehex(s["mqh1"].as_str().unwrap()))
        .collect();

    for (idx, s_obj) in sh["shares"].as_array().unwrap().iter().enumerate() {
        let blob = &vec_shares[idx];
        assert_eq!(
            shamir::share_commitment(blob).unwrap(),
            dehex_arr::<32>(s_obj["commitment"].as_str().unwrap())
        );
        let code_expected = s_obj["printable_code"].as_str().unwrap();
        assert_eq!(
            shamir::encode_share_code(blob).unwrap().as_str(),
            code_expected
        );
        assert_eq!(
            shamir::decode_share_code(code_expected).unwrap().as_slice(),
            blob.as_slice()
        );
    }
    for pair in [[0, 1], [0, 2], [1, 2]] {
        let rec = shamir::combine_shares(&[&vec_shares[pair[0]], &vec_shares[pair[1]]]).unwrap();
        assert_eq!(rec.as_slice(), legacy_secret.as_slice());
    }

    #[cfg(feature = "testkit")]
    {
        let repro = ms_pqv_core::testkit::deterministic_split_secret(
            &legacy_secret,
            sh["threshold"].as_u64().unwrap() as u8,
            sh["total_shares"].as_u64().unwrap() as u8,
            dehex_arr(sh["share_id"].as_str().unwrap()),
            &dehex(sh["coeffs"].as_str().unwrap()),
        )
        .expect("reproduce MQH1 shares");
        for (a, b) in repro.iter().zip(vec_shares.iter()) {
            assert_eq!(a.as_slice(), b.as_slice());
        }
    }

    // --- 2.8 ALL 14 Negative / Attack Vectors ---
    let sym0 = &v["mqn1_sym"][0];
    let sym0_key: [u8; 32] = dehex_arr(sym0["sym_key"].as_str().unwrap());
    let kem0_priv =
        HybridKem::from_secret_blob(&dehex(v["mqn1_kem"][0]["mqd1"].as_str().unwrap())).unwrap();
    let stream0_key: [u8; 32] = dehex_arr(v["mqc1"]["sym_cases"][0]["sym_key"].as_str().unwrap());
    let mqg0 = &v["mqg1"][0];
    let mqg0_vk = dehex(mqg0["mqv1"].as_str().unwrap());
    let mqg0_pt = dehex(mqg0["payload"].as_str().unwrap());
    let mqg0_dom = mqg0["domain_purpose"].as_str().unwrap();

    let negs = v["negative_vectors"].as_array().unwrap();
    assert_eq!(negs.len(), 14);
    for neg in negs {
        let id = neg["id"].as_str().unwrap();
        let target = neg["target"].as_str().unwrap();
        let expected = neg["expected_error"].as_str().unwrap();
        let err = match target {
            "mqn1_sym" => {
                let blob = dehex(neg["blob"].as_str().unwrap());
                let aad = neg["aad"].as_str().map(dehex).unwrap_or_default();
                envelope::open_sym(&sym0_key, &blob, None, &aad, &policy).unwrap_err()
            }
            "mqn1_sym_vault_policy" => {
                let blob = dehex(neg["blob"].as_str().unwrap());
                let aad = dehex(neg["aad"].as_str().unwrap());
                envelope::open_sym(&sym0_key, &blob, None, &aad, &LocalPolicy::mulverse_vault())
                    .unwrap_err()
            }
            "mqn1_kem_high_assurance" => {
                let blob = dehex(neg["blob"].as_str().unwrap());
                let aad = dehex(neg["aad"].as_str().unwrap());
                envelope::open_kem(&kem0_priv, &blob, &aad, &LocalPolicy::high_assurance())
                    .unwrap_err()
            }
            "mqg1" => {
                let sig = dehex(neg["signature"].as_str().unwrap());
                let ctx = VerifyContext::new(mqg0_dom);
                signing::verify(&mqg0_vk, &sig, &mqg0_pt, &ctx, &policy).unwrap_err()
            }
            "mqg1_high_assurance" => {
                let sig = dehex(neg["signature"].as_str().unwrap());
                let ctx = VerifyContext::new(mqg0_dom);
                signing::verify(
                    &mqg0_vk,
                    &sig,
                    &mqg0_pt,
                    &ctx,
                    &LocalPolicy::high_assurance(),
                )
                .unwrap_err()
            }
            "mqp1_portable" => {
                let blob = dehex(neg["blob"].as_str().unwrap());
                password::open_portable(pa_pw, &blob, Some(&pa_ask), &pa_aad, &policy).unwrap_err()
            }
            "mqp1_portable_vault_policy" => {
                let blob = dehex(neg["blob"].as_str().unwrap());
                password::open_portable(
                    pna_pw,
                    &blob,
                    None,
                    &pna_aad,
                    &LocalPolicy::mulverse_vault(),
                )
                .unwrap_err()
            }
            "mqc1_sym" => {
                let blob = dehex(neg["blob"].as_str().unwrap());
                let aad = dehex(neg["aad"].as_str().unwrap());
                let mut sink = Vec::new();
                streaming::open_stream_two_pass(
                    &StreamKey::Sym(&stream0_key),
                    &mut Cursor::new(&blob),
                    &mut sink,
                    None,
                    &aad,
                    &policy,
                )
                .unwrap_err()
            }
            other => panic!("unexpected negative vector target: {other}"),
        };

        let matched = match expected {
            "UnsupportedCapability" => matches!(err, Error::UnsupportedCapability),
            "DecryptionFailed" => matches!(err, Error::DecryptionFailed),
            "PolicyViolation" => matches!(err, Error::PolicyViolation(_)),
            "InvalidSignature" => matches!(err, Error::InvalidSignature),
            other => panic!("unknown expected_error: {other}"),
        };
        assert!(
            matched,
            "negative vector {id}: expected {expected}, got {err:?}"
        );
    }
}

// ===========================================================================
// 3. Security & Negative Invariant Tests
// ===========================================================================

#[test]
fn test_gf256_exhaustive_inverses_and_identities() {
    assert_eq!(shamir::gf_inv(0), 0);
    for a in 1u8..=255u8 {
        let inv = shamir::gf_inv(a);
        assert_eq!(shamir::gf_mul(a, inv), 1, "failed inverse for {a}");
        assert_eq!(shamir::gf_mul(inv, a), 1);
        assert_eq!(shamir::gf_mul(a, 0), 0);
        assert_eq!(shamir::gf_mul(a, 1), a);
    }
}

#[test]
fn test_bucket_padding_all_buckets_and_uniform_errors() {
    for &b in &BUCKETS {
        let max_for_b = b - 4;
        let pt = vec![0xA5u8; max_for_b];
        let padded = bucket_pad(&pt).unwrap();
        assert_eq!(padded.len(), b);
        assert_eq!(bucket_unpad(&padded).unwrap().as_slice(), pt.as_slice());
    }
    assert!(bucket_pad(&vec![0u8; MAX_BUCKET_PLAINTEXT + 1]).is_err());

    // Non-minimal bucket (10 bytes placed in 512 B instead of 256 B) -> DecryptionFailed
    let mut non_min = vec![0u8; 512];
    non_min[..4].copy_from_slice(&10u32.to_be_bytes());
    assert!(matches!(
        bucket_unpad(&non_min),
        Err(Error::DecryptionFailed)
    ));

    // Non-zero padding byte -> DecryptionFailed
    let mut nonzero = bucket_pad(b"secret").unwrap();
    let last = nonzero.len() - 1;
    nonzero[last] = 0x01;
    assert!(matches!(
        bucket_unpad(&nonzero),
        Err(Error::DecryptionFailed)
    ));

    // Non-bucket length -> DecryptionFailed
    assert!(matches!(
        bucket_unpad(&vec![0u8; 300]),
        Err(Error::DecryptionFailed)
    ));

    // Declared length > frame -> DecryptionFailed
    let mut overflow = vec![0u8; 256];
    overflow[..4].copy_from_slice(&500u32.to_be_bytes());
    assert!(matches!(
        bucket_unpad(&overflow),
        Err(Error::DecryptionFailed)
    ));
}

#[test]
fn test_mqg1_rejects_all_8_weak_ed25519_points_and_time_replay() {
    let weak_points = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        // Non-canonical y == p = 2^255 - 19
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
    let valid_vk = signer.verification_blob().to_vec();
    for hex_pt in weak_points {
        let mut forged_vk = valid_vk.clone();
        forged_vk[7..39].copy_from_slice(&dehex(hex_pt));
        assert!(
            matches!(
                signing::parse_verification_blob(&forged_vk),
                Err(Error::InvalidFormat(_))
            ),
            "weak Ed25519 point {hex_pt} MUST be rejected"
        );
    }

    // Time bounds, skew, domain separation, counter rollback, nonce mismatch
    let nonce = [0x42u8; 16];
    let opts = SignOptions {
        domain_purpose: "agent.device.policy",
        not_before: Some(1_000),
        expires_at: Some(2_000),
        nonce: Some(nonce),
        counter: Some(10),
    };
    let sig = signer.sign(b"policy-v10", &opts).unwrap();
    let policy = LocalPolicy::standard();

    // Missing now_unix without allow_unchecked_time_bounds -> rejected
    let ctx_no_time = VerifyContext::new("agent.device.policy");
    assert!(matches!(
        signing::verify(&valid_vk, &sig, b"policy-v10", &ctx_no_time, &policy),
        Err(Error::InvalidSignature)
    ));

    // Before not_before without skew -> rejected; with 5s skew -> accepted
    let mut ctx_early = VerifyContext {
        expected_domain: "agent.device.policy",
        now_unix: Some(995),
        max_clock_skew_secs: 0,
        require_time_bounds: true,
        allow_unchecked_time_bounds: false,
        expected_nonce: Some(nonce),
        min_counter: Some(10),
    };
    assert!(matches!(
        signing::verify(&valid_vk, &sig, b"policy-v10", &ctx_early, &policy),
        Err(Error::InvalidSignature)
    ));
    ctx_early.max_clock_skew_secs = 5;
    signing::verify(&valid_vk, &sig, b"policy-v10", &ctx_early, &policy).unwrap();

    // Expired -> rejected
    let mut ctx_expired = ctx_early.clone();
    ctx_expired.now_unix = Some(2_010);
    assert!(matches!(
        signing::verify(&valid_vk, &sig, b"policy-v10", &ctx_expired, &policy),
        Err(Error::InvalidSignature)
    ));

    // Counter rollback (min_counter = 11) -> rejected
    let mut ctx_rollback = ctx_early.clone();
    ctx_rollback.now_unix = Some(1_500);
    ctx_rollback.min_counter = Some(11);
    assert!(matches!(
        signing::verify(&valid_vk, &sig, b"policy-v10", &ctx_rollback, &policy),
        Err(Error::InvalidSignature)
    ));

    // Wrong domain -> rejected
    let mut ctx_wrong_dom = ctx_early;
    ctx_wrong_dom.now_unix = Some(1_500);
    ctx_wrong_dom.expected_domain = "mobile.rules.bundle";
    assert!(matches!(
        signing::verify(&valid_vk, &sig, b"policy-v10", &ctx_wrong_dom, &policy),
        Err(Error::InvalidSignature)
    ));

    // All-zero nonce refused at sign time
    let bad_opts = SignOptions {
        domain_purpose: "agent.device.policy",
        not_before: None,
        expires_at: None,
        nonce: Some([0u8; 16]),
        counter: None,
    };
    assert!(matches!(
        signer.sign(b"x", &bad_opts),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn test_mqc1_reordering_duplication_splicing_and_toctou() {
    let key = [0x11u8; 32];
    let kid = [0x22u8; 8];
    let pt = vec![0x5Au8; 40_000]; // 3 chunks at 16 KiB (16384 + 16384 + 7232)
    let mut stream_a = Vec::new();
    streaming::seal_stream_sym(
        &key,
        &kid,
        &mut Cursor::new(&pt),
        &mut stream_a,
        b"aad-a",
        suites::SUITE_MQC1_SYM_AES256GCM,
        16_384,
    )
    .unwrap();

    // Header(101) + hdr_commit(32) = 133 B
    // Intermediate record size = 5 + (16384 + 16) + 32 = 16437 B
    let hdr_len = 133usize;
    let rec_len = 5 + 16_384 + 16 + 32;
    let rec0 = &stream_a[hdr_len..hdr_len + rec_len];
    let rec1 = &stream_a[hdr_len + rec_len..hdr_len + 2 * rec_len];
    let tail = &stream_a[hdr_len + 2 * rec_len..];

    let policy = LocalPolicy::standard();

    // 1. Reorder chunk 0 and chunk 1
    let mut reordered = Vec::with_capacity(stream_a.len());
    reordered.extend_from_slice(&stream_a[..hdr_len]);
    reordered.extend_from_slice(rec1);
    reordered.extend_from_slice(rec0);
    reordered.extend_from_slice(tail);
    let mut out = Vec::new();
    assert!(matches!(
        streaming::open_stream_two_pass(
            &StreamKey::Sym(&key),
            &mut Cursor::new(&reordered),
            &mut out,
            Some(&kid),
            b"aad-a",
            &policy
        ),
        Err(Error::DecryptionFailed)
    ));
    assert!(
        out.is_empty(),
        "Two-Pass MUST emit ZERO bytes on reordered stream"
    );

    // 2. Duplicate chunk 0
    let mut duplicated = Vec::with_capacity(stream_a.len() + rec_len);
    duplicated.extend_from_slice(&stream_a[..hdr_len]);
    duplicated.extend_from_slice(rec0);
    duplicated.extend_from_slice(rec0);
    duplicated.extend_from_slice(rec1);
    duplicated.extend_from_slice(tail);
    assert!(matches!(
        streaming::open_stream_two_pass(
            &StreamKey::Sym(&key),
            &mut Cursor::new(&duplicated),
            &mut out,
            Some(&kid),
            b"aad-a",
            &policy
        ),
        Err(Error::DecryptionFailed)
    ));
    assert!(out.is_empty());

    // 3. Cross-stream chunk splicing (splice chunk 0 from stream B into stream A)
    let mut stream_b = Vec::new();
    streaming::seal_stream_sym(
        &key,
        &kid,
        &mut Cursor::new(&pt),
        &mut stream_b,
        b"aad-a",
        suites::SUITE_MQC1_SYM_AES256GCM,
        16_384,
    )
    .unwrap();
    let mut spliced = stream_a.clone();
    spliced[hdr_len..hdr_len + rec_len].copy_from_slice(&stream_b[hdr_len..hdr_len + rec_len]);
    assert!(matches!(
        streaming::open_stream_two_pass(
            &StreamKey::Sym(&key),
            &mut Cursor::new(&spliced),
            &mut out,
            Some(&kid),
            b"aad-a",
            &policy
        ),
        Err(Error::DecryptionFailed)
    ));
    assert!(out.is_empty());

    // 4. TOCTOU attack: swap stream_a -> stream_b on rewind between Pass 1 and Pass 2!
    struct ToctouReader {
        a: Vec<u8>,
        b: Vec<u8>,
        pos: usize,
        rewound: bool,
    }
    impl std::io::Read for ToctouReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let src = if self.rewound { &self.b } else { &self.a };
            if self.pos >= src.len() {
                return Ok(0);
            }
            let n = (src.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&src[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    impl std::io::Seek for ToctouReader {
        fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
            match pos {
                std::io::SeekFrom::Start(0) => {
                    self.pos = 0;
                    self.rewound = true;
                    Ok(0)
                }
                std::io::SeekFrom::Current(0) => Ok(self.pos as u64),
                _ => unreachable!(),
            }
        }
    }

    let mut toctou = ToctouReader {
        a: stream_a,
        b: stream_b,
        pos: 0,
        rewound: false,
    };
    let mut toctou_out = Vec::new();
    assert!(matches!(
        streaming::open_stream_two_pass(
            &StreamKey::Sym(&key),
            &mut toctou,
            &mut toctou_out,
            Some(&kid),
            b"aad-a",
            &policy
        ),
        Err(Error::DecryptionFailed)
    ));
    assert!(
        toctou_out.is_empty(),
        "TOCTOU swap MUST be rejected at header before emitting bytes"
    );
}

#[test]
fn test_mqp1_password_limits_and_inspect_envelope() {
    let long_pw = vec![b'a'; 1025];
    assert!(matches!(
        password::seal_portable(
            &long_pw,
            b"secret",
            None,
            b"",
            suites::SUITE_MQP1_PORTABLE_AES256GCM,
            PROFILE_MOBILE_STANDARD,
            true,
        ),
        Err(Error::InvalidInput(_))
    ));
    assert!(matches!(
        password::seal_portable(
            b"",
            b"secret",
            None,
            b"",
            suites::SUITE_MQP1_PORTABLE_AES256GCM,
            PROFILE_MOBILE_STANDARD,
            true,
        ),
        Err(Error::InvalidInput(_))
    ));

    // Verify inspect_envelope on both KEM and Sym
    let kem = HybridKem::generate(KemFamily::CompositeMax).unwrap();
    let env_kem = envelope::seal_kem(
        kem.public_blob(),
        b"hi",
        b"aad",
        suites::SUITE_MQN1_COMPOSITE1024_XCHACHA20,
        true,
    )
    .unwrap();
    let info = envelope::inspect_envelope(&env_kem).unwrap();
    assert_eq!(info.mode, envelope::EnvelopeMode::Kem);
    assert_eq!(info.suite_id, suites::SUITE_MQN1_COMPOSITE1024_XCHACHA20);
    assert_eq!(info.flags, FLAG_BUCKET_PADDED);
    assert!(info.bucket_padded);
    assert_eq!(info.id, kem.recipient_id());
    assert_eq!(
        envelope::envelope_overhead(suites::SUITE_MQN1_XWING_AES256GCM).unwrap(),
        104 + 1088 + 12
    );
    assert_eq!(
        envelope::envelope_overhead(suites::SUITE_MQN1_SYM_AES256GCM).unwrap(),
        101
    );
}

#[test]
fn test_mqr1_rejected_unconditionally_everywhere() {
    let mqr1_blob =
        b"MQR1\x01\xff\x01\x00\x00xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";
    let key = [0u8; 32];
    let kem = HybridKem::generate(KemFamily::XWing).unwrap();
    let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
    let policy = LocalPolicy::standard();

    assert!(matches!(
        envelope::inspect_envelope(mqr1_blob),
        Err(Error::UnsupportedCapability)
    ));
    assert!(matches!(
        envelope::open_sym(&key, mqr1_blob, None, b"", &policy),
        Err(Error::UnsupportedCapability)
    ));
    assert!(matches!(
        envelope::open_kem(&kem, mqr1_blob, b"", &policy),
        Err(Error::UnsupportedCapability)
    ));
    assert!(matches!(
        signing::verify(
            signer.verification_blob(),
            mqr1_blob,
            b"",
            &VerifyContext::new("a"),
            &policy
        ),
        Err(Error::UnsupportedCapability)
    ));
    assert!(matches!(
        password::open_portable(b"pw", mqr1_blob, None, b"", &policy),
        Err(Error::UnsupportedCapability)
    ));
    assert!(matches!(
        password::open_device_local(&key, mqr1_blob, None, None, b"", &policy),
        Err(Error::UnsupportedCapability)
    ));
    assert!(matches!(
        password::open_recovery(&key, mqr1_blob, None, b"", &policy),
        Err(Error::UnsupportedCapability)
    ));
    assert!(matches!(
        shamir::ShamirShare::decode(mqr1_blob),
        Err(Error::UnsupportedCapability)
    ));
    let mut out = Vec::new();
    assert!(matches!(
        streaming::open_stream_two_pass(
            &StreamKey::Sym(&key),
            &mut Cursor::new(mqr1_blob),
            &mut out,
            None,
            b"",
            &policy
        ),
        Err(Error::UnsupportedCapability)
    ));

    // Truncated / short `MQR1` blobs (< 61-byte common prefix) MUST also be
    // rejected with `UnsupportedCapability` rather than `DecryptionFailed`.
    let short_mqr1_blobs: Vec<Vec<u8>> = vec![
        b"MQR1".to_vec(),
        b"MQR1\x01".to_vec(),
        b"MQR1\x01\xff\x01".to_vec(),
        mqr1_blob[..23].to_vec(),
        mqr1_blob[..60].to_vec(),
    ];
    for short_blob in &short_mqr1_blobs {
        assert!(
            matches!(
                streaming::open_stream_two_pass(
                    &StreamKey::Sym(&key),
                    &mut Cursor::new(short_blob.as_slice()),
                    &mut out,
                    None,
                    b"",
                    &policy
                ),
                Err(Error::UnsupportedCapability)
            ),
            "short MQR1 blob of {} bytes must return UnsupportedCapability",
            short_blob.len()
        );
    }
}

#[test]
fn test_deterministic_parser_fuzz_stress_no_panics() {
    // 2,500 structured & randomized malformed inputs across EVERY parser
    let sym_key = [0xAAu8; 32];
    let kem = HybridKem::from_raw_secret(KemFamily::XWing, &[0xBBu8; 32]).unwrap();
    let signer = HybridSigner::from_seeds(
        suites::SUITE_MQG1_ED25519_MLDSA65,
        [0xCCu8; 32],
        [0xDDu8; 32],
    )
    .unwrap();
    let vk = signer.verification_blob().to_vec();
    let mut policy = LocalPolicy::standard();
    policy.max_argon2_memory_kib = 32_768;
    let ctx = VerifyContext::new("fuzz.domain");

    let magics: [&[u8]; 7] = [
        b"MQN1", b"MQG1", b"MQP1", b"MQC1", b"MQH1", b"MQK1", b"MQR1",
    ];
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut next_u64 = || -> u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };

    for iter in 0..2_500usize {
        let len = (next_u64() as usize) % 600;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() >> 56) as u8;
        }
        if len >= 4 && iter % 2 == 0 {
            let m = magics[iter % magics.len()];
            buf[..4].copy_from_slice(m);
            if len >= 5 {
                buf[4] = 0x01;
            }
        }

        let _ = envelope::inspect_envelope(&buf);
        let _ = envelope::open_sym(&sym_key, &buf, None, b"fuzz", &policy);
        let _ = envelope::open_kem(&kem, &buf, b"fuzz", &policy);
        let _ = kem::parse_public_blob(&buf);
        let _ = kem::parse_secret_blob(&buf);
        let _ = signing::parse_verification_blob(&buf);
        let _ = signing::parse_signing_blob(&buf);
        let _ = signing::verify(&vk, &buf, b"payload", &ctx, &policy);
        let _ = password::open_portable(b"pw", &buf, Some(&sym_key), b"fuzz", &policy);
        let _ = password::open_device_local(&sym_key, &buf, None, None, b"fuzz", &policy);
        let _ = password::open_recovery(&sym_key, &buf, None, b"fuzz", &policy);
        let _ = VaultRootBundle::decode(&buf);
        let _ = shamir::ShamirShare::decode(&buf);

        let mut stream_out = Vec::new();
        let sres = streaming::open_stream_two_pass(
            &StreamKey::Sym(&sym_key),
            &mut Cursor::new(&buf),
            &mut stream_out,
            None,
            b"fuzz",
            &policy,
        );
        if sres.is_err() {
            assert!(stream_out.is_empty());
        }

        match bucket_unpad(&buf) {
            Ok(pt) => assert_eq!(bucket_pad(&pt).unwrap().as_slice(), buf.as_slice()),
            Err(e) => assert!(matches!(e, Error::DecryptionFailed)),
        }
    }
}
