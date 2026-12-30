#![forbid(unsafe_code)]

use std::hint::black_box;
use std::io::Cursor;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use ms_pqv_core::{
    HybridKem, HybridSigner, KemFamily, LocalPolicy, PROFILE_DESKTOP_STANDARD, PROFILE_MOBILE_HIGH,
    PROFILE_MOBILE_STANDARD, SignOptions, StreamKey, VerifyContext, envelope, password, shamir,
    signing, streaming, suites,
};

fn bench_kem_and_envelopes(c: &mut Criterion) {
    let policy = LocalPolicy::standard();

    let mut kem_group = c.benchmark_group("MQN1_KEM");
    for (name, family, suite_id) in [
        (
            "XWing_AES256GCM",
            KemFamily::XWing,
            suites::SUITE_MQN1_XWING_AES256GCM,
        ),
        (
            "XWing_XChaCha20",
            KemFamily::XWing,
            suites::SUITE_MQN1_XWING_XCHACHA20,
        ),
        (
            "CompositeMax_AES256GCM",
            KemFamily::CompositeMax,
            suites::SUITE_MQN1_COMPOSITE1024_AES256GCM,
        ),
    ] {
        let kp = HybridKem::generate(family).unwrap();
        let pt = vec![0x42u8; 256];
        let env = envelope::seal_kem(kp.public_blob(), &pt, b"aad", suite_id, true).unwrap();

        kem_group.bench_function(BenchmarkId::new("keygen", name), |b| {
            b.iter(|| black_box(HybridKem::generate(black_box(family)).unwrap()))
        });
        kem_group.bench_function(BenchmarkId::new("seal_256B_padded", name), |b| {
            b.iter(|| {
                black_box(
                    envelope::seal_kem(
                        black_box(kp.public_blob()),
                        black_box(&pt),
                        b"aad",
                        suite_id,
                        true,
                    )
                    .unwrap(),
                )
            })
        });
        kem_group.bench_function(BenchmarkId::new("open_256B_padded", name), |b| {
            b.iter(|| {
                black_box(
                    envelope::open_kem(black_box(&kp), black_box(&env), b"aad", &policy).unwrap(),
                )
            })
        });
    }
    kem_group.finish();

    let mut sym_group = c.benchmark_group("MQN1_Sym");
    let sym_key = [0x11u8; 32];
    let kid = [0x22u8; 8];
    let pt = vec![0x55u8; 256];
    for (name, suite_id) in [
        ("AES256GCM", suites::SUITE_MQN1_SYM_AES256GCM),
        ("XChaCha20", suites::SUITE_MQN1_SYM_XCHACHA20),
    ] {
        let env = envelope::seal_sym(&sym_key, &kid, &pt, b"vault-item", suite_id, true).unwrap();
        sym_group.bench_function(BenchmarkId::new("seal_256B_padded", name), |b| {
            b.iter(|| {
                black_box(
                    envelope::seal_sym(
                        black_box(&sym_key),
                        black_box(&kid),
                        black_box(&pt),
                        b"vault-item",
                        suite_id,
                        true,
                    )
                    .unwrap(),
                )
            })
        });
        sym_group.bench_function(BenchmarkId::new("open_256B_padded", name), |b| {
            b.iter(|| {
                black_box(
                    envelope::open_sym(
                        black_box(&sym_key),
                        black_box(&env),
                        Some(&kid),
                        b"vault-item",
                        &policy,
                    )
                    .unwrap(),
                )
            })
        });
    }
    sym_group.finish();
}

fn bench_signatures(c: &mut Criterion) {
    let policy = LocalPolicy::standard();
    let mut group = c.benchmark_group("MQG1_HybridSig");
    let payload = vec![0xABu8; 1024];
    let opts = SignOptions {
        domain_purpose: "agent.device.policy",
        not_before: Some(1_798_000_000),
        expires_at: Some(1_798_000_600),
        nonce: Some([0x77u8; 16]),
        counter: Some(42),
    };
    let ctx = VerifyContext {
        expected_domain: "agent.device.policy",
        now_unix: Some(1_798_000_100),
        max_clock_skew_secs: 0,
        require_time_bounds: true,
        allow_unchecked_time_bounds: false,
        expected_nonce: Some([0x77u8; 16]),
        min_counter: Some(42),
    };

    for (name, suite_id) in [
        ("Ed25519_MLDSA65", suites::SUITE_MQG1_ED25519_MLDSA65),
        ("Ed25519_MLDSA87", suites::SUITE_MQG1_ED25519_MLDSA87),
    ] {
        let signer = HybridSigner::generate(suite_id).unwrap();
        let sig = signer.sign(&payload, &opts).unwrap();
        let vk = signer.verification_blob().to_vec();

        group.bench_function(BenchmarkId::new("sign_1KiB", name), |b| {
            b.iter(|| black_box(signer.sign(black_box(&payload), &opts).unwrap()))
        });
        group.bench_function(BenchmarkId::new("verify_1KiB", name), |b| {
            b.iter(|| {
                black_box(
                    signing::verify(
                        black_box(&vk),
                        black_box(&sig),
                        black_box(&payload),
                        &ctx,
                        &policy,
                    )
                    .unwrap(),
                )
            })
        });
    }
    group.finish();
}

fn bench_streaming_mqc1(c: &mut Criterion) {
    let policy = LocalPolicy::standard();
    let sym_key = [0x33u8; 32];
    let kid = [0x44u8; 8];
    let size = 4 * 1024 * 1024usize; // 4 MiB streaming throughput benchmark
    let pt = vec![0x99u8; size];

    let mut group = c.benchmark_group("MQC1_Stream_4MiB");
    group.throughput(Throughput::Bytes(size as u64));
    group.sample_size(20);

    for (name, suite_id) in [
        ("Sym_AES256GCM_64KiB", suites::SUITE_MQC1_SYM_AES256GCM),
        ("Sym_XChaCha20_64KiB", suites::SUITE_MQC1_SYM_XCHACHA20),
    ] {
        let mut encrypted = Vec::with_capacity(size + 8192);
        streaming::seal_stream_sym(
            &sym_key,
            &kid,
            &mut Cursor::new(&pt),
            &mut encrypted,
            b"pcap-bench",
            suite_id,
            65_536,
        )
        .unwrap();

        group.bench_function(BenchmarkId::new("seal", name), |b| {
            b.iter(|| {
                let mut sink = std::io::sink();
                black_box(
                    streaming::seal_stream_sym(
                        &sym_key,
                        &kid,
                        &mut Cursor::new(&pt),
                        &mut sink,
                        b"pcap-bench",
                        suite_id,
                        65_536,
                    )
                    .unwrap(),
                )
            })
        });
        group.bench_function(BenchmarkId::new("open_two_pass", name), |b| {
            b.iter(|| {
                let mut sink = std::io::sink();
                black_box(
                    streaming::open_stream_two_pass(
                        &StreamKey::Sym(&sym_key),
                        &mut Cursor::new(&encrypted),
                        &mut sink,
                        Some(&kid),
                        b"pcap-bench",
                        &policy,
                    )
                    .unwrap(),
                )
            })
        });
    }
    group.finish();
}

fn bench_shamir_and_argon2(c: &mut Criterion) {
    let mut sh_group = c.benchmark_group("MQH1_Shamir_2of3");
    let secret = [0xEEu8; 32];
    let shares = shamir::split_secret(&secret, 2, 3).unwrap();
    sh_group.bench_function("split_32B", |b| {
        b.iter(|| black_box(shamir::split_secret(black_box(&secret), 2, 3).unwrap()))
    });
    sh_group.bench_function("combine_2of3_32B", |b| {
        b.iter(|| black_box(shamir::combine_shares(&[&shares[0], &shares[2]]).unwrap()))
    });
    sh_group.finish();

    let mut pw_group = c.benchmark_group("MQP1_Portable_Argon2id");
    pw_group.sample_size(10);
    let ask = [0x77u8; 32];
    let vrb = [0x12u8; 53];
    for (name, profile) in [
        ("MobileStandard_19MiB_t2", PROFILE_MOBILE_STANDARD),
        ("MobileHigh_32MiB_t3", PROFILE_MOBILE_HIGH),
        ("DesktopStandard_64MiB_t3", PROFILE_DESKTOP_STANDARD),
    ] {
        pw_group.bench_function(BenchmarkId::new("seal_with_ask", name), |b| {
            b.iter(|| {
                black_box(
                    password::seal_portable(
                        b"bench-master-password",
                        &vrb,
                        Some(&ask),
                        b"vault-aad",
                        suites::SUITE_MQP1_PORTABLE_AES256GCM,
                        profile,
                        true,
                    )
                    .unwrap(),
                )
            })
        });
    }
    pw_group.finish();
}

criterion_group!(
    benches,
    bench_kem_and_envelopes,
    bench_signatures,
    bench_streaming_mqc1,
    bench_shamir_and_argon2
);
criterion_main!(benches);
