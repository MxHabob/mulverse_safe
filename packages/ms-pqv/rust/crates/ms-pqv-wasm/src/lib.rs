#![forbid(unsafe_code)]

//! WebAssembly (`wasm-bindgen`) bindings for **MS-PQV v1** (`@mulverse/ms-pqv`).
//!
//! Covers Web browsers, Node.js, Bun, and MV3 Browser Extensions with zero
//! Mulverse Safe application coupling and zero `unsafe` code.

use std::io::Cursor;

use ms_pqv::{
    Argon2Profile, Error, HybridKem, HybridSigner, KemFamily, LocalPolicy, SignOptions, StreamKey,
    VaultRootBundle, VerifyContext, combine_shares, decode_account_secret_key,
    decode_recovery_secret, decode_share_code, derive_vault_keys, encode_account_secret_key,
    encode_recovery_secret, encode_share_code, inspect_envelope, kdf, open_device_local, open_kem,
    open_portable, open_recovery, open_stream_two_pass, open_sym, open_vault_payload,
    recipient_id_from_public_blob, seal_device_local, seal_kem, seal_portable, seal_recovery,
    seal_stream_kem, seal_stream_sym, seal_sym, seal_vault_payload_default, share_commitment,
    split_secret, verify,
};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use zeroize::{ZeroizeOnDrop, Zeroizing};

fn map_err(err: Error) -> JsValue {
    let msg = match err {
        // Uniform detail-free decryption error (zero padding/auth oracle surface).
        Error::DecryptionFailed => "DecryptionFailed".to_owned(),
        Error::InvalidSignature => "InvalidSignature".to_owned(),
        Error::UnsupportedCapability => "UnsupportedCapability".to_owned(),
        Error::PolicyViolation(d) => format!("PolicyViolation: {d}"),
        Error::InvalidFormat(d) => format!("InvalidFormat: {d}"),
        Error::InvalidInput(d) => format!("InvalidInput: {d}"),
        Error::RngFailed => "RngFailed".to_owned(),
        Error::Io(e) => format!("Io: {e}"),
    };
    JsValue::from_str(&msg)
}

fn parse_policy(policy: &str) -> Result<LocalPolicy, JsValue> {
    match policy {
        "" | "standard" => Ok(LocalPolicy::standard()),
        "high_assurance" => Ok(LocalPolicy::high_assurance()),
        "mulverse_vault" => Ok(LocalPolicy::mulverse_vault()),
        _ => Err(JsValue::from_str("InvalidInput: unknown policy profile")),
    }
}

fn to_arr<const N: usize>(slice: &[u8], label: &str) -> Result<[u8; N], JsValue> {
    slice
        .try_into()
        .map_err(|_| JsValue::from_str(&format!("InvalidInput: {label} must be {N} bytes")))
}

fn to_opt_arr<const N: usize>(
    opt: Option<Vec<u8>>,
    label: &str,
) -> Result<Option<[u8; N]>, JsValue> {
    match opt {
        None => Ok(None),
        Some(v) => Ok(Some(to_arr::<N>(&v, label)?)),
    }
}

// ---------------------------------------------------------------------------
// Keypair Handles (Zeroized on Drop)
// ---------------------------------------------------------------------------

#[wasm_bindgen]
#[derive(ZeroizeOnDrop)]
pub struct WasmKemKeypair {
    #[zeroize(skip)]
    public_blob: Vec<u8>,
    secret_blob: Vec<u8>,
    #[zeroize(skip)]
    recipient_id: Vec<u8>,
}

#[wasm_bindgen]
impl WasmKemKeypair {
    #[wasm_bindgen(getter)]
    pub fn public_blob(&self) -> Vec<u8> {
        self.public_blob.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn secret_blob(&self) -> Vec<u8> {
        self.secret_blob.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn recipient_id(&self) -> Vec<u8> {
        self.recipient_id.clone()
    }
}

#[wasm_bindgen]
#[derive(ZeroizeOnDrop)]
pub struct WasmSigningKeypair {
    signing_blob: Vec<u8>,
    #[zeroize(skip)]
    verification_blob: Vec<u8>,
    #[zeroize(skip)]
    key_id: Vec<u8>,
}

#[wasm_bindgen]
impl WasmSigningKeypair {
    #[wasm_bindgen(getter)]
    pub fn signing_blob(&self) -> Vec<u8> {
        self.signing_blob.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn verification_blob(&self) -> Vec<u8> {
        self.verification_blob.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn key_id(&self) -> Vec<u8> {
        self.key_id.clone()
    }
}

// ---------------------------------------------------------------------------
// CSPRNG & KEM
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn random_bytes(len: usize) -> Result<Vec<u8>, JsValue> {
    if len > 1_048_576 {
        return Err(JsValue::from_str(
            "InvalidInput: random_bytes len exceeds 1 MiB",
        ));
    }
    let mut out = vec![0u8; len];
    kdf::fill_os_random(&mut out).map_err(map_err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn kem_generate(family: u8) -> Result<WasmKemKeypair, JsValue> {
    let fam = KemFamily::from_byte(family).map_err(map_err)?;
    let kp = HybridKem::generate(fam).map_err(map_err)?;
    Ok(WasmKemKeypair {
        public_blob: kp.public_blob().to_vec(),
        secret_blob: kp.secret_blob().to_vec(),
        recipient_id: kp.recipient_id().to_vec(),
    })
}

#[wasm_bindgen]
pub fn kem_public_from_secret(mqd1_blob: &[u8]) -> Result<Vec<u8>, JsValue> {
    let kp = HybridKem::from_secret_blob(mqd1_blob).map_err(map_err)?;
    Ok(kp.public_blob().to_vec())
}

#[wasm_bindgen]
pub fn kem_recipient_id(mqk1_blob: &[u8]) -> Result<Vec<u8>, JsValue> {
    let rid = recipient_id_from_public_blob(mqk1_blob).map_err(map_err)?;
    Ok(rid.to_vec())
}

// ---------------------------------------------------------------------------
// MQN1 Envelopes (KEM & Sym)
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn wasm_seal_kem(
    recipient_mqk1: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, JsValue> {
    seal_kem(recipient_mqk1, plaintext, aad, suite_id, bucket_padding).map_err(map_err)
}

#[wasm_bindgen]
pub fn wasm_open_kem(
    secret_mqd1: &[u8],
    envelope: &[u8],
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let kp = HybridKem::from_secret_blob(secret_mqd1).map_err(map_err)?;
    let pt = open_kem(&kp, envelope, aad, &pol).map_err(map_err)?;
    Ok(pt.to_vec())
}

#[wasm_bindgen]
pub fn wasm_seal_sym(
    sym_key: &[u8],
    key_id: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, JsValue> {
    let sk = Zeroizing::new(to_arr::<32>(sym_key, "sym_key")?);
    let kid = to_arr::<8>(key_id, "key_id")?;
    seal_sym(&sk, &kid, plaintext, aad, suite_id, bucket_padding).map_err(map_err)
}

#[wasm_bindgen]
pub fn wasm_open_sym(
    sym_key: &[u8],
    envelope: &[u8],
    expected_key_id: Option<Vec<u8>>,
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let sk = Zeroizing::new(to_arr::<32>(sym_key, "sym_key")?);
    let exp_kid = to_opt_arr::<8>(expected_key_id, "expected_key_id")?;
    let pt = open_sym(&sk, envelope, exp_kid.as_ref(), aad, &pol).map_err(map_err)?;
    Ok(pt.to_vec())
}

#[wasm_bindgen]
pub fn wasm_inspect_envelope_json(envelope: &[u8]) -> Result<String, JsValue> {
    let info = inspect_envelope(envelope).map_err(map_err)?;
    let val = serde_json::json!({
        "mode": match info.mode {
            ms_pqv::EnvelopeMode::Kem => "kem",
            ms_pqv::EnvelopeMode::Sym => "sym",
        },
        "suite_id": info.suite_id,
        "flags": info.flags,
        "bucket_padded": info.bucket_padded,
        "id_hex": hex::encode(info.id),
        "header_len": info.header_len,
        "ciphertext_len": info.ciphertext_len,
        "total_len": info.total_len,
    });
    Ok(val.to_string())
}

// ---------------------------------------------------------------------------
// MQG1 Mandatory Hybrid Signatures
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn sig_generate(suite_id: u16) -> Result<WasmSigningKeypair, JsValue> {
    let signer = HybridSigner::generate(suite_id).map_err(map_err)?;
    Ok(WasmSigningKeypair {
        signing_blob: signer.signing_blob().to_vec(),
        verification_blob: signer.verification_blob().to_vec(),
        key_id: signer.key_id().to_vec(),
    })
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_sig_sign(
    mqs1_blob: &[u8],
    payload: &[u8],
    domain_purpose: &str,
    not_before: Option<u64>,
    expires_at: Option<u64>,
    nonce: Option<Vec<u8>>,
    counter: Option<u64>,
) -> Result<Vec<u8>, JsValue> {
    let signer = HybridSigner::from_signing_blob(mqs1_blob).map_err(map_err)?;
    let nonce_arr = to_opt_arr::<16>(nonce, "nonce")?;
    let opts = SignOptions {
        domain_purpose,
        not_before,
        expires_at,
        nonce: nonce_arr,
        counter,
    };
    signer.sign(payload, &opts).map_err(map_err)
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_sig_verify_json(
    mqv1_blob: &[u8],
    signature: &[u8],
    payload: &[u8],
    expected_domain: &str,
    now_unix: Option<u64>,
    max_clock_skew_secs: u64,
    require_time_bounds: bool,
    allow_unchecked_time_bounds: bool,
    expected_nonce: Option<Vec<u8>>,
    min_counter: Option<u64>,
    policy: &str,
) -> Result<String, JsValue> {
    let pol = parse_policy(policy)?;
    let exp_nonce = to_opt_arr::<16>(expected_nonce, "expected_nonce")?;
    let ctx = VerifyContext {
        expected_domain,
        now_unix,
        max_clock_skew_secs,
        require_time_bounds,
        allow_unchecked_time_bounds,
        expected_nonce: exp_nonce,
        min_counter,
    };
    let meta = verify(mqv1_blob, signature, payload, &ctx, &pol).map_err(map_err)?;
    let val = serde_json::json!({
        "suite_id": meta.suite_id,
        "key_id_hex": hex::encode(meta.key_id),
        "domain_purpose": meta.domain_purpose,
        "not_before": meta.not_before,
        "expires_at": meta.expires_at,
        "nonce_hex": meta.nonce.map(hex::encode),
        "counter": meta.counter,
    });
    Ok(val.to_string())
}

// ---------------------------------------------------------------------------
// MQP1 Password & Vault Hierarchy
// ---------------------------------------------------------------------------

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_seal_portable(
    password: &[u8],
    plaintext: &[u8],
    account_secret_key: Option<Vec<u8>>,
    aad: &[u8],
    suite_id: u16,
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
    bucket_padding: bool,
) -> Result<Vec<u8>, JsValue> {
    let ask = to_opt_arr::<32>(account_secret_key, "account_secret_key")?.map(Zeroizing::new);
    let profile = Argon2Profile {
        memory_kib,
        time_cost,
        parallelism,
    };
    seal_portable(
        password,
        plaintext,
        ask.as_deref(),
        aad,
        suite_id,
        profile,
        bucket_padding,
    )
    .map_err(map_err)
}

#[wasm_bindgen]
pub fn wasm_open_portable(
    password: &[u8],
    blob: &[u8],
    account_secret_key: Option<Vec<u8>>,
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let ask = to_opt_arr::<32>(account_secret_key, "account_secret_key")?.map(Zeroizing::new);
    let pt = open_portable(password, blob, ask.as_deref(), aad, &pol).map_err(map_err)?;
    Ok(pt.to_vec())
}

#[wasm_bindgen]
#[allow(clippy::too_many_arguments)]
pub fn wasm_seal_device_local(
    device_pepper: &[u8],
    device_id: &[u8],
    plaintext: &[u8],
    unlock_secret: Option<Vec<u8>>,
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, JsValue> {
    let pep = Zeroizing::new(to_arr::<32>(device_pepper, "device_pepper")?);
    let did = to_arr::<16>(device_id, "device_id")?;
    let us = to_opt_arr::<32>(unlock_secret, "unlock_secret")?.map(Zeroizing::new);
    seal_device_local(
        &pep,
        &did,
        plaintext,
        us.as_deref(),
        aad,
        suite_id,
        bucket_padding,
    )
    .map_err(map_err)
}

#[wasm_bindgen]
pub fn wasm_open_device_local(
    device_pepper: &[u8],
    blob: &[u8],
    expected_device_id: Option<Vec<u8>>,
    unlock_secret: Option<Vec<u8>>,
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let pep = Zeroizing::new(to_arr::<32>(device_pepper, "device_pepper")?);
    let exp_id = to_opt_arr::<16>(expected_device_id, "expected_device_id")?;
    let us = to_opt_arr::<32>(unlock_secret, "unlock_secret")?.map(Zeroizing::new);
    let pt = open_device_local(&pep, blob, exp_id.as_ref(), us.as_deref(), aad, &pol)
        .map_err(map_err)?;
    Ok(pt.to_vec())
}

#[wasm_bindgen]
pub fn wasm_seal_recovery(
    recovery_secret: &[u8],
    recovery_id: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    bucket_padding: bool,
) -> Result<Vec<u8>, JsValue> {
    let rs = Zeroizing::new(to_arr::<32>(recovery_secret, "recovery_secret")?);
    let rid = to_arr::<8>(recovery_id, "recovery_id")?;
    seal_recovery(&rs, &rid, plaintext, aad, suite_id, bucket_padding).map_err(map_err)
}

#[wasm_bindgen]
pub fn wasm_open_recovery(
    recovery_secret: &[u8],
    blob: &[u8],
    expected_recovery_id: Option<Vec<u8>>,
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let rs = Zeroizing::new(to_arr::<32>(recovery_secret, "recovery_secret")?);
    let exp_id = to_opt_arr::<8>(expected_recovery_id, "expected_recovery_id")?;
    let pt = open_recovery(&rs, blob, exp_id.as_ref(), aad, &pol).map_err(map_err)?;
    Ok(pt.to_vec())
}

#[wasm_bindgen]
pub fn wasm_encode_account_secret_key(ask: &[u8]) -> Result<String, JsValue> {
    let arr = Zeroizing::new(to_arr::<32>(ask, "account_secret_key")?);
    Ok(encode_account_secret_key(&arr).to_string())
}

#[wasm_bindgen]
pub fn wasm_decode_account_secret_key(code: &str) -> Result<Vec<u8>, JsValue> {
    let out = decode_account_secret_key(code).map_err(map_err)?;
    Ok(out.to_vec())
}

#[wasm_bindgen]
pub fn wasm_encode_recovery_secret(recovery_secret: &[u8]) -> Result<String, JsValue> {
    let arr = Zeroizing::new(to_arr::<32>(recovery_secret, "recovery_secret")?);
    Ok(encode_recovery_secret(&arr).to_string())
}

#[wasm_bindgen]
pub fn wasm_decode_recovery_secret(code: &str) -> Result<Vec<u8>, JsValue> {
    let out = decode_recovery_secret(code).map_err(map_err)?;
    Ok(out.to_vec())
}

#[wasm_bindgen]
pub fn wasm_derive_vault_keys_json(
    vault_id: &[u8],
    key_version: u32,
    vault_root_key: &[u8],
    sig_suite_id: u16,
    kem_family: u8,
) -> Result<String, JsValue> {
    let bundle = VaultRootBundle {
        vault_id: to_arr::<16>(vault_id, "vault_id")?,
        key_version,
        vault_root_key: to_arr::<32>(vault_root_key, "vault_root_key")?,
    };
    let fam = KemFamily::from_byte(kem_family).map_err(map_err)?;
    let derived = derive_vault_keys(&bundle, sig_suite_id, fam).map_err(map_err)?;
    let val = serde_json::json!({
        "vault_item_key_hex": hex::encode(derived.vault_item_key),
        "vault_item_key_id_hex": hex::encode(derived.vault_item_key_id),
        "vault_stream_key_hex": hex::encode(derived.vault_stream_key),
        "identity_mqs1_hex": hex::encode(&*derived.vault_identity_signer.signing_blob()),
        "identity_mqv1_hex": hex::encode(derived.vault_identity_signer.verification_blob()),
        "user_kem_mqd1_hex": hex::encode(&*derived.user_kem.secret_blob()),
        "user_kem_mqk1_hex": hex::encode(derived.user_kem.public_blob()),
    });
    Ok(val.to_string())
}

// ---------------------------------------------------------------------------
// MQC1 Streaming (Two-Pass) & Automatic Vault Handoff
// ---------------------------------------------------------------------------

#[wasm_bindgen]
pub fn wasm_seal_stream_sym(
    sym_key: &[u8],
    key_id: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    chunk_size: u32,
) -> Result<Vec<u8>, JsValue> {
    let sk = Zeroizing::new(to_arr::<32>(sym_key, "sym_key")?);
    let kid = to_arr::<8>(key_id, "key_id")?;
    let mut out = Vec::new();
    seal_stream_sym(
        &sk,
        &kid,
        &mut Cursor::new(plaintext),
        &mut out,
        aad,
        suite_id,
        chunk_size,
    )
    .map_err(map_err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn wasm_open_stream_sym_two_pass(
    sym_key: &[u8],
    stream_blob: &[u8],
    expected_key_id: Option<Vec<u8>>,
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let sk = Zeroizing::new(to_arr::<32>(sym_key, "sym_key")?);
    let exp_kid = to_opt_arr::<8>(expected_key_id, "expected_key_id")?;
    let mut out = Vec::new();
    open_stream_two_pass(
        &StreamKey::Sym(&sk),
        &mut Cursor::new(stream_blob),
        &mut out,
        exp_kid.as_ref(),
        aad,
        &pol,
    )
    .map_err(map_err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn wasm_seal_stream_kem(
    recipient_mqk1: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    suite_id: u16,
    chunk_size: u32,
) -> Result<Vec<u8>, JsValue> {
    let mut out = Vec::new();
    seal_stream_kem(
        recipient_mqk1,
        &mut Cursor::new(plaintext),
        &mut out,
        aad,
        suite_id,
        chunk_size,
    )
    .map_err(map_err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn wasm_open_stream_kem_two_pass(
    secret_mqd1: &[u8],
    stream_blob: &[u8],
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let kp = HybridKem::from_secret_blob(secret_mqd1).map_err(map_err)?;
    let mut out = Vec::new();
    open_stream_two_pass(
        &StreamKey::Kem(&kp),
        &mut Cursor::new(stream_blob),
        &mut out,
        None,
        aad,
        &pol,
    )
    .map_err(map_err)?;
    Ok(out)
}

#[wasm_bindgen]
pub fn wasm_seal_vault_payload(
    item_key: &[u8],
    stream_key: &[u8],
    key_id: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let ik = Zeroizing::new(to_arr::<32>(item_key, "item_key")?);
    let sk = Zeroizing::new(to_arr::<32>(stream_key, "stream_key")?);
    let kid = to_arr::<8>(key_id, "key_id")?;
    seal_vault_payload_default(&ik, &sk, &kid, plaintext, aad).map_err(map_err)
}

#[wasm_bindgen]
pub fn wasm_open_vault_payload(
    item_key: &[u8],
    stream_key: &[u8],
    blob: &[u8],
    expected_key_id: Option<Vec<u8>>,
    aad: &[u8],
    policy: &str,
) -> Result<Vec<u8>, JsValue> {
    let pol = parse_policy(policy)?;
    let ik = Zeroizing::new(to_arr::<32>(item_key, "item_key")?);
    let sk = Zeroizing::new(to_arr::<32>(stream_key, "stream_key")?);
    let exp_kid = to_opt_arr::<8>(expected_key_id, "expected_key_id")?;
    let pt = open_vault_payload(&ik, &sk, blob, exp_kid.as_ref(), aad, &pol).map_err(map_err)?;
    Ok(pt.to_vec())
}

// ---------------------------------------------------------------------------
// MQH1 Constant-Time Shamir GF(256)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct WasmShareEntry {
    index: u8,
    mqh1_hex: String,
    commitment_hex: String,
    printable_code: String,
}

#[wasm_bindgen]
pub fn wasm_shamir_split_json(
    secret: &[u8],
    threshold: u8,
    total_shares: u8,
) -> Result<String, JsValue> {
    let shares = split_secret(secret, threshold, total_shares).map_err(map_err)?;
    let mut entries = Vec::with_capacity(shares.len());
    for (idx, s) in shares.iter().enumerate() {
        let commit = share_commitment(s).map_err(map_err)?;
        let code = encode_share_code(s).map_err(map_err)?;
        entries.push(WasmShareEntry {
            index: u8::try_from(idx + 1).expect("1..=255"),
            mqh1_hex: hex::encode(&**s),
            commitment_hex: hex::encode(commit),
            printable_code: code.to_string(),
        });
    }
    serde_json::to_string(&entries).map_err(|_| JsValue::from_str("InvalidFormat: json error"))
}

#[wasm_bindgen]
pub fn wasm_shamir_combine_hex_json(share_hexes_json: &str) -> Result<Vec<u8>, JsValue> {
    let hexes: Vec<String> = serde_json::from_str(share_hexes_json)
        .map_err(|_| JsValue::from_str("InvalidInput: expected JSON array of hex MQH1 blobs"))?;
    let mut blobs = Vec::with_capacity(hexes.len());
    for h in hexes {
        blobs.push(Zeroizing::new(
            hex::decode(h).map_err(|_| JsValue::from_str("InvalidFormat: bad hex share"))?,
        ));
    }
    let refs: Vec<&[u8]> = blobs.iter().map(|b| b.as_slice()).collect();
    let out = combine_shares(&refs).map_err(map_err)?;
    Ok(out.to_vec())
}

#[wasm_bindgen]
pub fn wasm_shamir_combine_codes_json(codes_json: &str) -> Result<Vec<u8>, JsValue> {
    let codes: Vec<String> = serde_json::from_str(codes_json)
        .map_err(|_| JsValue::from_str("InvalidInput: expected JSON array of MSPQV-SH1 codes"))?;
    let mut blobs = Vec::with_capacity(codes.len());
    for c in &codes {
        blobs.push(decode_share_code(c).map_err(map_err)?);
    }
    let refs: Vec<&[u8]> = blobs.iter().map(|b| b.as_slice()).collect();
    let out = combine_shares(&refs).map_err(map_err)?;
    Ok(out.to_vec())
}

#[wasm_bindgen]
pub fn wasm_shamir_share_commitment(mqh1_blob: &[u8]) -> Result<Vec<u8>, JsValue> {
    Ok(share_commitment(mqh1_blob).map_err(map_err)?.to_vec())
}

#[wasm_bindgen]
pub fn wasm_shamir_encode_share_code(mqh1_blob: &[u8]) -> Result<String, JsValue> {
    Ok(encode_share_code(mqh1_blob).map_err(map_err)?.to_string())
}

#[wasm_bindgen]
pub fn wasm_shamir_decode_share_code(code: &str) -> Result<Vec<u8>, JsValue> {
    Ok(decode_share_code(code).map_err(map_err)?.to_vec())
}
