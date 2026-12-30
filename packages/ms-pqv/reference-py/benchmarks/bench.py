"""Benchmarks for the ms_pqv reference toolkit and underlying primitives.

Run from packages/ms-pqv/reference-py/:
    python3 benchmarks/bench.py

Writes benchmarks/results.json and benchmarks/RESULTS.md.
"""

from __future__ import annotations

import hashlib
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
from ms_pqv import aead, chunked, envelope, xwing  # noqa: E402
from ms_pqv.kdf import derive_material  # noqa: E402
from ms_pqv.kem import FAMILY_COMPOSITE_MAX, FAMILY_XWING, HybridKEM  # noqa: E402

RESULTS: dict = {}


def measure(fn, *, min_time: float = 0.25, max_iters: int = 1_000_000) -> tuple[float, float]:
    """Return (ops_per_second, seconds_per_op)."""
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


def bench_primitives() -> None:
    # --- KEM primitives -------------------------------------------------
    x_seed, x_pk = xwing.generate()
    x_ss, x_ct = xwing.encapsulate(x_pk)

    ops, sec = measure(lambda: xwing.generate())
    record("xwing_keygen", ops, "ops/s", {"ms_per_op": sec * 1e3})
    pk_fixed = x_pk
    ops, sec = measure(lambda: xwing.encapsulate(pk_fixed))
    record("xwing_encaps", ops, "ops/s", {"ms_per_op": sec * 1e3})
    seed_fixed, ct_fixed = x_seed, x_ct
    ops, sec = measure(lambda: xwing.decapsulate(seed_fixed, ct_fixed))
    record("xwing_decaps", ops, "ops/s", {"ms_per_op": sec * 1e3})

    comp = HybridKEM.generate(FAMILY_COMPOSITE_MAX)
    comp_pub = comp.public_blob()
    comp_ss, comp_ct = ms_pqv.encapsulate_to(comp_pub)[1:]
    ops, sec = measure(lambda: HybridKEM.generate(FAMILY_COMPOSITE_MAX))
    record("composite_keygen", ops, "ops/s", {"ms_per_op": sec * 1e3})
    ops, sec = measure(lambda: ms_pqv.encapsulate_to(comp_pub))
    record("composite_encaps", ops, "ops/s", {"ms_per_op": sec * 1e3})
    ops, sec = measure(lambda: comp.decapsulate(comp_ct))
    record("composite_decaps", ops, "ops/s", {"ms_per_op": sec * 1e3})

    for name, cls in [("mlkem768", mlkem.MLKEM768PrivateKey), ("mlkem1024", mlkem.MLKEM1024PrivateKey)]:
        key = cls.generate()
        pub = key.public_key()
        ss, ct = pub.encapsulate()
        ops, sec = measure(lambda cls=cls: cls.generate())
        record(f"{name}_keygen", ops, "ops/s", {"ms_per_op": sec * 1e3})
        ops, sec = measure(lambda pub=pub: pub.encapsulate())
        record(f"{name}_encaps", ops, "ops/s", {"ms_per_op": sec * 1e3})
        ops, sec = measure(lambda key=key, ct=ct: key.decapsulate(ct))
        record(f"{name}_decaps", ops, "ops/s", {"ms_per_op": sec * 1e3})

    # --- X25519 / Ed25519 ----------------------------------------------
    xk = x25519.X25519PrivateKey.generate()
    xpeer = x25519.X25519PrivateKey.generate()
    xpeer_pub = xpeer.public_key()
    ops, sec = measure(lambda: x25519.X25519PrivateKey.generate())
    record("x25519_keygen", ops, "ops/s", {"ms_per_op": sec * 1e3})
    ops, sec = measure(lambda: xk.exchange(xpeer_pub))
    record("x25519_dh", ops, "ops/s", {"ms_per_op": sec * 1e3})

    ed = ed25519.Ed25519PrivateKey.generate()
    ed_pub = ed.public_key()
    ed_sig = ed.sign(b"x" * 64)
    ops, sec = measure(lambda: ed25519.Ed25519PrivateKey.generate())
    record("ed25519_keygen", ops, "ops/s", {"ms_per_op": sec * 1e3})
    ops, sec = measure(lambda: ed.sign(b"x" * 64))
    record("ed25519_sign", ops, "ops/s", {"ms_per_op": sec * 1e3})
    ops, sec = measure(lambda: ed_pub.verify(ed_sig, b"x" * 64))
    record("ed25519_verify", ops, "ops/s", {"ms_per_op": sec * 1e3})

    # --- ML-DSA and hybrid signatures ----------------------------------
    for name, cls in [("mldsa65", mldsa.MLDSA65PrivateKey), ("mldsa87", mldsa.MLDSA87PrivateKey)]:
        key = cls.generate()
        pub = key.public_key()
        sig = key.sign(b"x" * 64)
        ops, sec = measure(lambda cls=cls: cls.generate())
        record(f"{name}_keygen", ops, "ops/s", {"ms_per_op": sec * 1e3})
        ops, sec = measure(lambda key=key: key.sign(b"x" * 64))
        record(f"{name}_sign", ops, "ops/s", {"ms_per_op": sec * 1e3})
        ops, sec = measure(lambda pub=pub, sig=sig: pub.verify(sig, b"x" * 64))
        record(f"{name}_verify", ops, "ops/s", {"ms_per_op": sec * 1e3})

    for name, suite in [("hybridsig65", ms_pqv.SUITE_ED25519_MLDSA65), ("hybridsig87", ms_pqv.SUITE_ED25519_MLDSA87)]:
        signer = ms_pqv.HybridSigner.generate(suite)
        vk = signer.verification_blob()
        sig = signer.sign(b"x" * 64)
        ops, sec = measure(lambda signer=signer: signer.sign(b"x" * 64))
        record(f"{name}_sign", ops, "ops/s", {"ms_per_op": sec * 1e3})
        ops, sec = measure(lambda vk=vk, sig=sig: ms_pqv.verify(vk, sig, b"x" * 64))
        record(f"{name}_verify", ops, "ops/s", {"ms_per_op": sec * 1e3})

    # --- HKDF -----------------------------------------------------------
    secret = b"\x42" * 32
    header = b"\x24" * 64
    ops, sec = measure(lambda: derive_material(secret, header, b"bench|", 64))
    record("hkdf_sha512_64B", ops, "ops/s", {"ms_per_op": sec * 1e3})


def bench_aead() -> None:
    sizes = {"64B": 64, "1KiB": 1024, "64KiB": 64 * 1024, "1MiB": 1024 * 1024}
    for alg_name, alg in [("aes256gcm", aead.AEAD_AES256_GCM), ("xchacha20poly1305", aead.AEAD_XCHACHA20_POLY1305)]:
        key = os.urandom(32)
        nonce = os.urandom(aead.NONCE_LEN[alg])
        for size_name, size in sizes.items():
            data = os.urandom(size)
            ct = aead.encrypt(alg, key, nonce, data, b"aad")
            ops, sec = measure(lambda alg=alg, key=key, nonce=nonce, data=data: aead.encrypt(alg, key, nonce, data, b"aad"), min_time=0.15)
            record(f"aead_{alg_name}_enc_{size_name}", ops, "ops/s", {"ms_per_op": sec * 1e3, "MBps": size * ops / 1e6})
            ops, sec = measure(lambda alg=alg, key=key, nonce=nonce, ct=ct: aead.decrypt(alg, key, nonce, ct, b"aad"), min_time=0.15)
            record(f"aead_{alg_name}_dec_{size_name}", ops, "ops/s", {"ms_per_op": sec * 1e3, "MBps": size * ops / 1e6})


def bench_envelopes() -> None:
    keys = {suite: HybridKEM.generate(envelope.SUITES[suite][0]) for suite in envelope.SUITES}
    for suite, kem in keys.items():
        sname = envelope.SUITE_NAMES[suite].replace("+", "_").replace("-", "_")
        for size_name, size in [("64B", 64), ("64KiB", 64 * 1024), ("1MiB", 1024 * 1024)]:
            data = os.urandom(size)
            env = ms_pqv.seal(kem.public_blob(), data, aad=b"bench", suite=suite)
            ops, sec = measure(lambda kem=kem, data=data, suite=suite: ms_pqv.seal(kem.public_blob(), data, aad=b"bench", suite=suite), min_time=0.2)
            record(f"envelope_{sname}_seal_{size_name}", ops, "ops/s", {"ms_per_op": sec * 1e3, "MBps": size * ops / 1e6, "overhead": len(env) - size})
            ops, sec = measure(lambda kem=kem, env=env: ms_pqv.open_envelope(kem, env, aad=b"bench"), min_time=0.2)
            record(f"envelope_{sname}_open_{size_name}", ops, "ops/s", {"ms_per_op": sec * 1e3, "MBps": size * ops / 1e6})


def bench_chunked() -> None:
    data = os.urandom(16 * 1024 * 1024)
    for suite in envelope.SUITES:
        kem = HybridKEM.generate(envelope.SUITES[suite][0])
        blob = ms_pqv.seal_chunks(kem.public_blob(), data, aad=b"bench", suite=suite)
        _, sec_seal = measure(lambda kem=kem, suite=suite: ms_pqv.seal_chunks(kem.public_blob(), data, aad=b"bench", suite=suite), min_time=0.2, max_iters=64)
        _, sec_open = measure(lambda kem=kem, blob=blob: ms_pqv.open_chunks(kem, blob, aad=b"bench"), min_time=0.2, max_iters=64)
        sname = f"suite{suite}"
        record(f"chunked_{sname}_seal_16MiB", 1 / sec_seal, "ops/s", {"ms_per_op": sec_seal * 1e3, "MBps": len(data) / sec_seal / 1e6})
        record(f"chunked_{sname}_open_16MiB", 1 / sec_open, "ops/s", {"ms_per_op": sec_open * 1e3, "MBps": len(data) / sec_open / 1e6})


def bench_password() -> None:
    from argon2.low_level import Type, hash_secret_raw

    salt = b"\x11" * 16
    secret = b"correct horse battery staple"
    for label, m, t, p in [
        ("owasp_19MiB_t2_p1", 19456, 2, 1),
        ("owasp_46MiB_t1_p1", 47104, 1, 1),
        ("ms_pqv_64MiB_t3_p1", 65536, 3, 1),
        ("rfc_64MiB_t3_p4", 65536, 3, 4),
    ]:
        times = []
        for _ in range(4):
            t0 = time.perf_counter()
            hash_secret_raw(secret=secret, salt=salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID, version=19)
            times.append(time.perf_counter() - t0)
        record(f"argon2id_{label}", 1 / statistics.median(times), "ops/s", {"ms_per_op": statistics.median(times) * 1e3, "params": f"m={m}KiB,t={t},p={p}"})


def bench_hashes() -> None:
    data = b"\xa5" * (1024 * 1024)
    for name, fn in [
        ("sha256", lambda: hashlib.sha256(data).digest()),
        ("sha512", lambda: hashlib.sha512(data).digest()),
        ("sha3_256", lambda: hashlib.sha3_256(data).digest()),
        ("blake2b", lambda: hashlib.blake2b(data).digest()),
        ("shake256_32", lambda: hashlib.shake_256(data).digest(32)),
    ]:
        ops, sec = measure(fn, min_time=0.15, max_iters=10000)
        record(f"hash_{name}_1MiB", ops, "ops/s", {"MBps": 1.0 * ops})


def write_markdown() -> None:
    lines = []
    lines.append("# MS-PQV v1 (`ms_pqv`) — benchmark results\n")
    lines.append(f"- CPU: {platform.processor() or platform.machine()}, {os.cpu_count()} logical cores")
    lines.append(f"- Python {platform.python_version()}, cryptography {cryptography.__version__}, OpenSSL {__import__('ssl').OPENSSL_VERSION}")
    lines.append("- Single-threaded, in-memory operations; Python call overhead included.\n")

    lines.append("## KEM and signature primitives\n")
    lines.append("| Operation | ops/s | ms/op |")
    lines.append("|---|---:|---:|")
    for key, val in RESULTS.items():
        if key.startswith(("xwing_", "composite_", "mlkem", "x25519_", "ed25519_", "mldsa", "hybridsig", "hkdf_")):
            lines.append(f"| `{key}` | {_human(val['value'])} | {val['ms_per_op']:.4f} |")

    lines.append("\n## AEAD throughput\n")
    lines.append("| Operation | ops/s | ms/op | MB/s |")
    lines.append("|---|---:|---:|---:|")
    for key, val in RESULTS.items():
        if key.startswith("aead_"):
            lines.append(f"| `{key}` | {_human(val['value'])} | {val['ms_per_op']:.4f} | {val.get('MBps', 0):.1f} |")

    lines.append("\n## Hybrid envelope (end-to-end)\n")
    lines.append("| Operation | ops/s | ms/op | MB/s | overhead (B) |")
    lines.append("|---|---:|---:|---:|---:|")
    for key, val in RESULTS.items():
        if key.startswith("envelope_"):
            lines.append(f"| `{key}` | {_human(val['value'])} | {val['ms_per_op']:.4f} | {val.get('MBps', 0):.1f} | {val.get('overhead', '')} |")

    lines.append("\n## Chunked encryption, 16 MiB blob, 1 MiB chunks\n")
    lines.append("| Operation | ms/op | MB/s |")
    lines.append("|---|---:|---:|")
    for key, val in RESULTS.items():
        if key.startswith("chunked_"):
            lines.append(f"| `{key}` | {val['ms_per_op']:.2f} | {val['MBps']:.1f} |")

    lines.append("\n## Argon2id\n")
    lines.append("| Profile | params | ms/hash | hashes/s |")
    lines.append("|---|---|---:|---:|")
    for key, val in RESULTS.items():
        if key.startswith("argon2id_"):
            lines.append(f"| `{key}` | {val['params']} | {val['ms_per_op']:.1f} | {val['value']:.2f} |")

    lines.append("\n## Hashes (1 MiB input)\n")
    lines.append("| Hash | MB/s |")
    lines.append("|---|---:|")
    for key, val in RESULTS.items():
        if key.startswith("hash_"):
            lines.append(f"| `{key}` | {val['MBps']:.0f} |")

    (ROOT / "benchmarks" / "RESULTS.md").write_text("\n".join(lines) + "\n")


def main() -> None:
    RESULTS["environment"] = {
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
    }
    bench_primitives()
    bench_aead()
    bench_envelopes()
    bench_chunked()
    bench_password()
    bench_hashes()
    (ROOT / "benchmarks" / "results.json").write_text(json.dumps(RESULTS, indent=2))
    write_markdown()
    print(f"wrote {ROOT / 'benchmarks' / 'RESULTS.md'}")


if __name__ == "__main__":
    main()
