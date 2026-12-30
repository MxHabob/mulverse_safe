"""Benchmarks for the MS-PQV v1 Python reference oracle (ms_pqv).

Run from repo root:
    PYTHONDONTWRITEBYTECODE=1 python3 packages/ms-pqv/reference-py/benchmarks/bench.py

Writes benchmarks/results.json and benchmarks/RESULTS.md with real measured numbers.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cryptography  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519  # noqa: E402

import ms_pqv  # noqa: E402
from ms_pqv import aead, envelope, kdf, kem, password, shamir, signing, streaming, suites, xwing  # noqa: E402

RESULTS: dict = {}


def measure(fn, *, min_time: float = 0.2, max_iters: int = 1_000_000) -> tuple[float, float]:
    fn()  # warmup
    iters = 1
    while True:
        t0 = time.perf_counter()
        for _ in range(iters):
            fn()
        dt = time.perf_counter() - t0
        if dt >= min_time or iters >= max_iters:
            return iters / dt, dt / iters
        iters = min(iters * 2, max_iters)


def record(name: str, value: float, unit: str, extra: dict | None = None) -> None:
    entry = {"value": value, "unit": unit}
    if extra:
        entry.update(extra)
    RESULTS[name] = entry


def _human(value: float) -> str:
    if value >= 1e9:
        return f"{value / 1e9:.2f}G"
    if value >= 1e6:
        return f"{value / 1e6:.2f}M"
    if value >= 1e3:
        return f"{value / 1e3:.2f}k"
    return f"{value:.1f}"


def bench_all() -> None:
    # KEM & Signatures
    x_seed, x_pk = xwing.generate()
    _, x_ct = xwing.encapsulate(x_pk)
    for name, fn in [
        ("xwing_keygen", xwing.generate),
        ("xwing_encaps", lambda: xwing.encapsulate(x_pk)),
        ("xwing_decaps", lambda: xwing.decapsulate(x_seed, x_ct)),
    ]:
        ops, sec = measure(fn)
        record(name, ops, "ops/s", {"ms_per_op": sec * 1e3})

    comp = kem.HybridKEM.generate(kem.FAMILY_COMPOSITE_MAX)
    comp_pub = comp.public_blob()
    _, _, comp_ct = kem.encapsulate_to(comp_pub)
    for name, fn in [
        ("composite_max_keygen", lambda: kem.HybridKEM.generate(kem.FAMILY_COMPOSITE_MAX)),
        ("composite_max_encaps", lambda: kem.encapsulate_to(comp_pub)),
        ("composite_max_decaps", lambda: comp.decapsulate(comp_ct)),
    ]:
        ops, sec = measure(fn)
        record(name, ops, "ops/s", {"ms_per_op": sec * 1e3})

    for label, sid in [("mqg1_mldsa65", suites.SUITE_MQG1_ED25519_MLDSA65), ("mqg1_mldsa87", suites.SUITE_MQG1_ED25519_MLDSA87)]:
        signer = signing.HybridSigner.generate(sid)
        vk = signer.verification_blob()
        sig = signer.sign(b"x" * 64, domain_purpose="agent.device.policy", counter=1)
        ctx = signing.VerifyContext(expected_domain="agent.device.policy", min_counter=1)
        ops, sec = measure(lambda s=signer: s.sign(b"x" * 64, domain_purpose="agent.device.policy", counter=1))
        record(f"{label}_sign", ops, "ops/s", {"ms_per_op": sec * 1e3})
        ops, sec = measure(lambda v=vk, sg=sig, c=ctx: signing.verify(v, sg, b"x" * 64, ctx=c))
        record(f"{label}_verify", ops, "ops/s", {"ms_per_op": sec * 1e3})

    # MQN1-Sym (Vault items, Bucket Padded)
    sym_key, sym_kid = os.urandom(32), os.urandom(8)
    for label, sid in [("mqn1_sym_aes256gcm", suites.SUITE_MQN1_SYM_AES256GCM), ("mqn1_sym_xchacha20", suites.SUITE_MQN1_SYM_XCHACHA20)]:
        pt = b"x" * 200
        env = envelope.seal_sym(sym_key, sym_kid, pt, aad=b"vault", suite_id=sid, bucket_padding=True)
        ops, sec = measure(lambda s=sid: envelope.seal_sym(sym_key, sym_kid, pt, aad=b"vault", suite_id=s, bucket_padding=True))
        record(f"{label}_seal_200B_padded", ops, "ops/s", {"ms_per_op": sec * 1e3, "wire_bytes": len(env)})
        ops, sec = measure(lambda e=env: envelope.open_sym(sym_key, e, expected_key_id=sym_kid, aad=b"vault"))
        record(f"{label}_open_200B_padded", ops, "ops/s", {"ms_per_op": sec * 1e3})

    # MQN1-KEM (64B)
    kx = kem.HybridKEM.generate(kem.FAMILY_XWING)
    env_k = envelope.seal_kem(kx.public_blob(), b"x" * 64, aad=b"share")
    ops, sec = measure(lambda: envelope.seal_kem(kx.public_blob(), b"x" * 64, aad=b"share"))
    record("mqn1_kem_xwing_aes256gcm_seal_64B", ops, "ops/s", {"ms_per_op": sec * 1e3, "wire_bytes": len(env_k)})
    ops, sec = measure(lambda: envelope.open_kem(kx, env_k, aad=b"share"))
    record("mqn1_kem_xwing_aes256gcm_open_64B", ops, "ops/s", {"ms_per_op": sec * 1e3})

    # MQC1 True Constant-Memory Streaming (8 MiB, 64 KiB chunks)
    data_8m = os.urandom(8 * 1024 * 1024)
    for label, sid in [("mqc1_sym_aes256gcm", suites.SUITE_MQC1_SYM_AES256GCM), ("mqc1_sym_xchacha20", suites.SUITE_MQC1_SYM_XCHACHA20)]:
        out = io.BytesIO()
        streaming.seal_stream_sym(sym_key, sym_kid, io.BytesIO(data_8m), out, aad=b"stream", suite_id=sid, chunk_size=65_536)
        ct_8m = out.getvalue()
        _, sec_s = measure(lambda s=sid: streaming.seal_stream_sym(sym_key, sym_kid, io.BytesIO(data_8m), io.BytesIO(), aad=b"stream", suite_id=s, chunk_size=65_536), min_time=0.2, max_iters=16)
        _, sec_o = measure(lambda c=ct_8m: streaming.open_stream_two_pass(sym_key, io.BytesIO(c), io.BytesIO(), expected_key_id=sym_kid, aad=b"stream"), min_time=0.2, max_iters=16)
        record(f"{label}_seal_8MiB_64KiB_chunks", 1 / sec_s, "ops/s", {"ms_per_op": sec_s * 1e3, "MBps": len(data_8m) / sec_s / 1e6})
        record(f"{label}_open_twopass_8MiB_64KiB_chunks", 1 / sec_o, "ops/s", {"ms_per_op": sec_o * 1e3, "MBps": len(data_8m) / sec_o / 1e6})

    # Constant-Time Shamir GF(256) 2-of-3 (32B secret)
    sec32 = os.urandom(32)
    sh = shamir.split_secret(sec32, threshold=2, total_shares=3)
    ops, sec = measure(lambda: shamir.split_secret(sec32, threshold=2, total_shares=3))
    record("mqh1_shamir_ct_split_2of3_32B", ops, "ops/s", {"ms_per_op": sec * 1e3})
    ops, sec = measure(lambda: shamir.combine_shares([sh[0], sh[2]]))
    record("mqh1_shamir_ct_combine_2of3_32B", ops, "ops/s", {"ms_per_op": sec * 1e3})

    # Argon2id OWASP Profiles
    from argon2.low_level import Type, hash_secret_raw

    salt = b"\x11" * 32
    secret = b"correct horse battery staple"
    for label, prof in [
        ("mobile_standard_19MiB_t2_p1", password.PROFILE_MOBILE_STANDARD),
        ("mobile_high_32MiB_t3_p1", password.PROFILE_MOBILE_HIGH),
        ("desktop_standard_64MiB_t3_p1", password.PROFILE_DESKTOP_STANDARD),
    ]:
        times = []
        for _ in range(3):
            t0 = time.perf_counter()
            hash_secret_raw(secret=secret, salt=salt, time_cost=prof.time_cost, memory_cost=prof.memory_kib, parallelism=prof.parallelism, hash_len=32, type=Type.ID, version=0x13)
            times.append(time.perf_counter() - t0)
        med = statistics.median(times)
        record(f"argon2id_{label}", 1 / med, "ops/s", {"ms_per_op": med * 1e3, "params": f"m={prof.memory_kib}KiB,t={prof.time_cost},p={prof.parallelism}"})


def write_markdown() -> None:
    lines = [
        "# MS-PQV v1 (`ms_pqv` Python Reference Oracle) — Measured Benchmarks\n",
        f"- CPU: {platform.processor() or platform.machine()}, {os.cpu_count()} logical cores",
        f"- Python {platform.python_version()}, cryptography {cryptography.__version__}, OpenSSL {__import__('ssl').OPENSSL_VERSION}",
        "- Note: Python reference oracle measurements include Python interpreter overhead; native Rust (`ms-pqv-core`) benchmarks will be measured separately in Batch 4.\n",
        "| Operation | ops/s | ms/op | Notes |",
        "|---|---:|---:|---|",
    ]
    for k, v in RESULTS.items():
        if k == "environment":
            continue
        notes = []
        if "MBps" in v:
            notes.append(f"{v['MBps']:.1f} MB/s")
        if "wire_bytes" in v:
            notes.append(f"{v['wire_bytes']} B wire")
        if "params" in v:
            notes.append(v["params"])
        lines.append(f"| `{k}` | {_human(v['value'])} | {v['ms_per_op']:.4f} | {', '.join(notes)} |")
    (ROOT / "benchmarks" / "RESULTS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    RESULTS["environment"] = {
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
    }
    bench_all()
    (ROOT / "benchmarks" / "results.json").write_text(json.dumps(RESULTS, indent=2) + "\n", encoding="utf-8")
    write_markdown()
    print(f"wrote {ROOT / 'benchmarks' / 'RESULTS.md'}")


if __name__ == "__main__":
    main()
