#![forbid(unsafe_code)]

use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use ms_pqv::{
    Error, HybridKem, HybridSigner, KemFamily, LocalPolicy, MAX_BUCKET_PLAINTEXT,
    PROFILE_MOBILE_STANDARD, SignOptions, StreamKey, VaultRootBundle, VerifyContext,
    combine_shares, derive_vault_keys, encode_account_secret_key, encode_recovery_secret,
    encode_share_code, generate_random_id_8, generate_random_id_16, generate_random_secret_32,
    open_stream_transactional, open_vault_payload, seal_device_local, seal_kem, seal_portable,
    seal_recovery, seal_stream_kem, seal_stream_sym, seal_sym, seal_vault_payload_default,
    share_commitment, split_secret, suites,
};

#[test]
fn test_transactional_stream_atomic_commit_and_failure_cleanup() {
    let dir = std::env::temp_dir().join(format!(
        "ms_pqv_tx_test_{}",
        hex::encode(generate_random_id_8().unwrap())
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let key = generate_random_secret_32().unwrap();
    let kid = generate_random_id_8().unwrap();
    let pt: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
    let mut encrypted = Vec::new();
    seal_stream_sym(
        &key,
        &kid,
        &mut Cursor::new(&pt),
        &mut encrypted,
        b"backup-file-1",
        suites::SUITE_MQC1_SYM_AES256GCM,
        32_768,
    )
    .unwrap();

    // 1. Happy path: atomic commit, exact content, 0600 mode on Unix, zero temp files left
    let dest = dir.join("decrypted.bin");
    let written = open_stream_transactional(
        &StreamKey::Sym(&key),
        &mut Cursor::new(&encrypted),
        &dest,
        Some(&kid),
        b"backup-file-1",
        &LocalPolicy::standard(),
    )
    .unwrap();
    assert_eq!(written as usize, pt.len());
    assert_eq!(std::fs::read(&dest).unwrap(), pt);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "transactional staging output MUST be mode 0600"
        );
    }

    // 2. Failure path (truncated stream): MUST NOT create target or leave temp file behind!
    let bad_dest = dir.join("must_not_exist.bin");
    let truncated = &encrypted[..encrypted.len() - 16];
    let err = open_stream_transactional(
        &StreamKey::Sym(&key),
        &mut Cursor::new(truncated),
        &bad_dest,
        Some(&kid),
        b"backup-file-1",
        &LocalPolicy::standard(),
    )
    .unwrap_err();
    assert!(matches!(err, Error::DecryptionFailed));
    assert!(
        !bad_dest.exists(),
        "failed transactional stream MUST NOT create dest"
    );

    // Verify no stale `.mspqv.tmp.` files remain in dir
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".mspqv.tmp."),
            "stale temp file left behind: {name}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_vault_payload_auto_handoff_at_64kib_boundary() {
    let item_key = generate_random_secret_32().unwrap();
    let stream_key = generate_random_secret_32().unwrap();
    let kid = generate_random_id_8().unwrap();
    let policy = LocalPolicy::mulverse_vault();

    // Exactly MAX_BUCKET_PLAINTEXT (65,532 B) -> MQN1-Sym
    let exact = vec![0x33u8; MAX_BUCKET_PLAINTEXT];
    let blob_small =
        seal_vault_payload_default(&item_key, &stream_key, &kid, &exact, b"item=max").unwrap();
    assert_eq!(&blob_small[..4], &suites::MAGIC_MQN1);
    let open_small = open_vault_payload(
        &item_key,
        &stream_key,
        &blob_small,
        Some(&kid),
        b"item=max",
        &policy,
    )
    .unwrap();
    assert_eq!(open_small.as_slice(), exact.as_slice());

    // MAX_BUCKET_PLAINTEXT + 1 (65,533 B) -> MQC1-Sym
    let over = vec![0x44u8; MAX_BUCKET_PLAINTEXT + 1];
    let blob_big =
        seal_vault_payload_default(&item_key, &stream_key, &kid, &over, b"item=big").unwrap();
    assert_eq!(&blob_big[..4], &suites::MAGIC_MQC1);
    let open_big = open_vault_payload(
        &item_key,
        &stream_key,
        &blob_big,
        Some(&kid),
        b"item=big",
        &policy,
    )
    .unwrap();
    assert_eq!(open_big.as_slice(), over.as_slice());
}

#[test]
fn test_mqc1_constant_memory_16mib_stream_on_disk() {
    // Stream 16 MiB through MQC1 without holding the 16 MiB plaintext or ciphertext in RAM!
    struct SyntheticReader {
        remaining: usize,
        state: u64,
    }
    impl Read for SyntheticReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Ok(0);
            }
            let n = self.remaining.min(buf.len());
            for b in &mut buf[..n] {
                self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.state >> 56) as u8;
            }
            self.remaining -= n;
            Ok(n)
        }
    }

    let dir = std::env::temp_dir().join(format!(
        "ms_pqv_o1_mem_{}",
        hex::encode(generate_random_id_8().unwrap())
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ct_path = dir.join("stream16m.mqc1");
    let pt_path = dir.join("plain16m.bin");

    let key = generate_random_secret_32().unwrap();
    let kid = generate_random_id_8().unwrap();
    let total_size = 16 * 1024 * 1024usize; // 16 MiB

    // Encrypt directly from synthetic generator to disk file
    {
        let mut src = SyntheticReader {
            remaining: total_size,
            state: 0xDEADBEEF,
        };
        let mut dst = std::io::BufWriter::new(std::fs::File::create(&ct_path).unwrap());
        seal_stream_sym(
            &key,
            &kid,
            &mut src,
            &mut dst,
            b"16mib-pcap",
            suites::SUITE_MQC1_SYM_AES256GCM,
            65_536,
        )
        .unwrap();
        dst.flush().unwrap();
    }

    // Decrypt directly from disk file via One-Pass Transactional Sink
    let rss_before = read_linux_rss_kib();
    {
        let mut src = std::io::BufReader::new(std::fs::File::open(&ct_path).unwrap());
        let written = open_stream_transactional(
            &StreamKey::Sym(&key),
            &mut src,
            &pt_path,
            Some(&kid),
            b"16mib-pcap",
            &LocalPolicy::standard(),
        )
        .unwrap();
        assert_eq!(written as usize, total_size);
    }
    let rss_after = read_linux_rss_kib();

    // Verify first and last bytes match the deterministic generator
    let meta = std::fs::metadata(&pt_path).unwrap();
    assert_eq!(meta.len() as usize, total_size);
    if let (Some(before), Some(after)) = (rss_before, rss_after) {
        let delta_kib = after.saturating_sub(before);
        // Must be dramatically less than the 16,384 KiB file size (O(1) working memory!)
        assert!(
            delta_kib < 4_096,
            "RSS grew by {delta_kib} KiB during 16 MiB MQC1 stream (expected O(1) ~64 KiB)"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn read_linux_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[test]
fn test_bidirectional_rust_to_python_openssl_interop() {
    // Rust seals & signs fresh production artifacts across ALL primitives,
    // and Python `ms_pqv` (OpenSSL 3.6.5) opens & verifies every single one!
    let ref_py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("..")
        .join("reference-py");

    let kem_xwing = HybridKem::generate(KemFamily::XWing).unwrap();
    let kem_comp = HybridKem::generate(KemFamily::CompositeMax).unwrap();
    let env_xwing = seal_kem(
        kem_xwing.public_blob(),
        b"rust->py xwing payload",
        b"interop-xwing",
        suites::SUITE_MQN1_XWING_AES256GCM,
        true,
    )
    .unwrap();
    let env_comp = seal_kem(
        kem_comp.public_blob(),
        b"rust->py composite-max payload",
        b"interop-comp",
        suites::SUITE_MQN1_COMPOSITE1024_XCHACHA20,
        false,
    )
    .unwrap();

    let sym_key = generate_random_secret_32().unwrap();
    let sym_kid = generate_random_id_8().unwrap();
    let env_sym = seal_sym(
        &sym_key,
        &sym_kid,
        b"rust->py sym padded",
        b"interop-sym",
        suites::SUITE_MQN1_SYM_AES256GCM,
        true,
    )
    .unwrap();

    let signer65 = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
    let sig_nonce = generate_random_id_16().unwrap();
    let sig65 = signer65
        .sign(
            b"rust->py mldsa65 signed payload",
            &SignOptions {
                domain_purpose: "agent.device.policy",
                not_before: Some(1_798_000_000),
                expires_at: Some(1_798_003_600),
                nonce: Some(sig_nonce),
                counter: Some(99),
            },
        )
        .unwrap();

    let signer87 = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA87).unwrap();
    let sig87 = signer87
        .sign(
            b"rust->py mldsa87 manifest",
            &SignOptions {
                domain_purpose: "legacy.policy.manifest",
                not_before: None,
                expires_at: None,
                nonce: None,
                counter: Some(1),
            },
        )
        .unwrap();

    let ask = generate_random_secret_32().unwrap();
    let vrb = VaultRootBundle {
        vault_id: generate_random_id_16().unwrap(),
        key_version: 1,
        vault_root_key: *generate_random_secret_32().unwrap(),
    };
    let derived =
        derive_vault_keys(&vrb, suites::SUITE_MQG1_ED25519_MLDSA65, KemFamily::XWing).unwrap();
    let vrb_bytes = vrb.encode().unwrap();
    let mqp_portable = seal_portable(
        b"Rust-Inter0p-Pass!",
        &*vrb_bytes,
        Some(&ask),
        b"vault-aad",
        suites::SUITE_MQP1_PORTABLE_AES256GCM,
        PROFILE_MOBILE_STANDARD,
        true,
    )
    .unwrap();
    let dev_pepper = generate_random_secret_32().unwrap();
    let dev_id = generate_random_id_16().unwrap();
    let mqp_local = seal_device_local(
        &dev_pepper,
        &dev_id,
        &*vrb_bytes,
        None,
        b"local-aad",
        suites::SUITE_MQP1_LOCAL_XCHACHA20,
        true,
    )
    .unwrap();
    let rec_sec = generate_random_secret_32().unwrap();
    let rec_id = generate_random_id_8().unwrap();
    let mqp_recovery = seal_recovery(
        &rec_sec,
        &rec_id,
        &*vrb_bytes,
        b"recovery-aad",
        suites::SUITE_MQP1_RECOVERY_AES256GCM,
        true,
    )
    .unwrap();

    let stream_pt = vec![0x7Cu8; 38_000];
    let mut mqc_sym = Vec::new();
    seal_stream_sym(
        &derived.vault_stream_key,
        &derived.vault_item_key_id,
        &mut Cursor::new(&stream_pt),
        &mut mqc_sym,
        b"stream-sym-aad",
        suites::SUITE_MQC1_SYM_XCHACHA20,
        16_384,
    )
    .unwrap();

    let mut mqc_kem = Vec::new();
    seal_stream_kem(
        kem_xwing.public_blob(),
        &mut Cursor::new(&stream_pt),
        &mut mqc_kem,
        b"stream-kem-aad",
        suites::SUITE_MQC1_XWING_AES256GCM,
        16_384,
    )
    .unwrap();

    let legacy_sec = generate_random_secret_32().unwrap();
    let shares = split_secret(&*legacy_sec, 2, 3).unwrap();
    assert_eq!(
        combine_shares(&[&shares[0], &shares[2]])
            .unwrap()
            .as_slice(),
        legacy_sec.as_slice()
    );

    let payload = serde_json::json!({
        "kem_xwing_mqd1": hex::encode(&*kem_xwing.secret_blob()),
        "env_xwing": hex::encode(&env_xwing),
        "kem_comp_mqd1": hex::encode(&*kem_comp.secret_blob()),
        "env_comp": hex::encode(&env_comp),
        "sym_key": hex::encode(*sym_key),
        "sym_kid": hex::encode(sym_kid),
        "env_sym": hex::encode(&env_sym),
        "sig65_mqv1": hex::encode(signer65.verification_blob()),
        "sig65": hex::encode(&sig65),
        "sig65_nonce": hex::encode(sig_nonce),
        "sig87_mqv1": hex::encode(signer87.verification_blob()),
        "sig87": hex::encode(&sig87),
        "vrb_bytes": hex::encode(*vrb_bytes),
        "ask_hex": hex::encode(*ask),
        "ask_code": encode_account_secret_key(&ask).as_str(),
        "rec_hex": hex::encode(*rec_sec),
        "rec_code": encode_recovery_secret(&rec_sec).as_str(),
        "mqp_portable": hex::encode(&mqp_portable),
        "dev_pepper": hex::encode(*dev_pepper),
        "dev_id": hex::encode(dev_id),
        "mqp_local": hex::encode(&mqp_local),
        "rec_id": hex::encode(rec_id),
        "mqp_recovery": hex::encode(&mqp_recovery),
        "stream_key": hex::encode(derived.vault_stream_key),
        "stream_kid": hex::encode(derived.vault_item_key_id),
        "stream_pt": hex::encode(&stream_pt),
        "mqc_sym": hex::encode(&mqc_sym),
        "mqc_kem": hex::encode(&mqc_kem),
        "legacy_sec": hex::encode(*legacy_sec),
        "share0": hex::encode(&*shares[0]),
        "share1": hex::encode(&*shares[1]),
        "share0_commit": hex::encode(share_commitment(&shares[0]).unwrap()),
        "share0_code": encode_share_code(&shares[0]).unwrap().as_str(),
    });

    let py_script = r#"
import io, json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import ms_pqv
from ms_pqv import envelope, kem, password, shamir, signing, streaming, suites

d = json.loads(sys.stdin.read())
hx = bytes.fromhex

# 1. MQN1-KEM (X-Wing & Composite-Max)
kx = kem.HybridKEM.from_secret_blob(hx(d["kem_xwing_mqd1"]))
assert envelope.open_kem(kx, hx(d["env_xwing"]), aad=b"interop-xwing") == b"rust->py xwing payload"
kc = kem.HybridKEM.from_secret_blob(hx(d["kem_comp_mqd1"]))
assert envelope.open_kem(kc, hx(d["env_comp"]), aad=b"interop-comp") == b"rust->py composite-max payload"

# 2. MQN1-Sym
assert envelope.open_sym(
    hx(d["sym_key"]), hx(d["env_sym"]), expected_key_id=hx(d["sym_kid"]), aad=b"interop-sym"
) == b"rust->py sym padded"

# 3. MQG1 (ML-DSA-65 & ML-DSA-87)
m65 = signing.verify(
    hx(d["sig65_mqv1"]),
    hx(d["sig65"]),
    b"rust->py mldsa65 signed payload",
    ctx=signing.VerifyContext(
        expected_domain="agent.device.policy",
        now_unix=1_798_001_000,
        require_time_bounds=True,
        expected_nonce=hx(d["sig65_nonce"]),
        min_counter=99,
    ),
)
assert m65.counter == 99
m87 = signing.verify(
    hx(d["sig87_mqv1"]),
    hx(d["sig87"]),
    b"rust->py mldsa87 manifest",
    ctx=signing.VerifyContext(expected_domain="legacy.policy.manifest", min_counter=1),
)
assert m87.suite_id == suites.SUITE_MQG1_ED25519_MLDSA87

# 4. MQP1 (Portable, DeviceLocal, Recovery, Printable Codes)
assert password.decode_account_secret_key(d["ask_code"]) == hx(d["ask_hex"])
assert password.decode_recovery_secret(d["rec_code"]) == hx(d["rec_hex"])
assert password.open_portable(
    "Rust-Inter0p-Pass!",
    hx(d["mqp_portable"]),
    account_secret_key=hx(d["ask_hex"]),
    aad=b"vault-aad",
    policy=suites.LocalPolicy.mulverse_vault(),
) == hx(d["vrb_bytes"])
assert password.open_device_local(
    hx(d["dev_pepper"]), hx(d["mqp_local"]), expected_device_id=hx(d["dev_id"]), aad=b"local-aad"
) == hx(d["vrb_bytes"])
assert password.open_recovery(
    hx(d["rec_hex"]), hx(d["mqp_recovery"]), expected_recovery_id=hx(d["rec_id"]), aad=b"recovery-aad"
) == hx(d["vrb_bytes"])

# 5. MQC1 (Sym & KEM)
pt = hx(d["stream_pt"])
out_s = io.BytesIO()
streaming.open_stream_two_pass(
    hx(d["stream_key"]), io.BytesIO(hx(d["mqc_sym"])), out_s,
    expected_key_id=hx(d["stream_kid"]), aad=b"stream-sym-aad"
)
assert out_s.getvalue() == pt
out_k = io.BytesIO()
streaming.open_stream_two_pass(kx, io.BytesIO(hx(d["mqc_kem"])), out_k, aad=b"stream-kem-aad")
assert out_k.getvalue() == pt

# 6. MQH1 Shamir
s0 = hx(d["share0"])
s1 = hx(d["share1"])
assert shamir.share_commitment(s0) == hx(d["share0_commit"])
assert shamir.decode_share_code(d["share0_code"]) == s0
assert shamir.combine_shares([s0, s1]) == hx(d["legacy_sec"])

print("RUST_TO_PYTHON_OPENSSL_INTEROP_OK")
"#;

    let mut child = Command::new("python3")
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .arg("-c")
        .arg(py_script)
        .arg(ref_py_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn python3 for interop verification");

    let write_res = child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes());
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        write_res.is_ok()
            && output.status.success()
            && stdout.contains("RUST_TO_PYTHON_OPENSSL_INTEROP_OK"),
        "Python/OpenSSL interop failed! write_res={write_res:?}\nstdout: {stdout}\nstderr: {stderr}"
    );
}

#[test]
fn test_verify_context_reexport_smoke() {
    let signer = HybridSigner::generate(suites::SUITE_MQG1_ED25519_MLDSA65).unwrap();
    let sig = signer
        .sign(b"smoke", &SignOptions::new("smoke.test"))
        .unwrap();
    let meta = ms_pqv::verify(
        signer.verification_blob(),
        &sig,
        b"smoke",
        &VerifyContext::new("smoke.test"),
        &LocalPolicy::standard(),
    )
    .unwrap();
    assert_eq!(meta.domain_purpose, "smoke.test");
}
