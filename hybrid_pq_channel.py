#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
hybrid_pq_channel.py — مرجع تعليمي (وليس للإنتاج قبل تدقيق مستقل) لقناة تشفير
هجينة مقاومة للحوسبة الكمية، ومصمَّمة بحيث يصعب "سوء استخدامها".

الغرض: إثبات عملي لمبدأ "لا تخترع العجلة": لا توجد هنا أي بدائية تشفير مُخترَعة.
كل مكوّن معياري ومُدقَّق، والابتكار كله في التركيب والنظافة (composition & hygiene):

  * X25519 (RFC 7748) + ML-KEM-768 (FIPS 203) داخل مُدمِج هجين على نمط X-Wing
    (SHA3-256(ss_M || ss_X || pk_E || pk_X)) — سرّية كمية + سرّية أمامية.
  * HKDF-SHA-256 (RFC 5869) بفصل نطاقات (domain separation) لكل جدول مفاتيح.
  * ML-DSA-65 (FIPS 204) أو Ed25519 (RFC 8032) لمصادقة المصافحة.
  * AES-256-GCM-SIV (RFC 8452) — AEAD مقاوم لإعادة استخدام النونس،
    أو XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) للأجهزة بدون تسريع AES.
  * مفتاح فريد لكل رسالة (ratchet متماثل على نمط Signal KDF_CK):
    النونس حتمي وآمن لأن كل مفتاح يُستعمل مرة واحدة فقط.
  * Argon2id (RFC 9106) بمعاملات OWASP للاشتقاق من أسرار منخفضة الإنتروبيا.

المتطلبات: Python >= 3.10، cryptography >= 46 (OpenSSL 3.5+)، pynacl، argon2-cffi.
مطابقة اختيارية مع تنفيذ مستقل: kyber-py.

الاستعمال:
    python hybrid_pq_channel.py selftest              # اختبارات موجبة وسلبية
    python hybrid_pq_channel.py demo                 # سيناريو: مصافحة، رسائل، هجمات تفشل
    python hybrid_pq_channel.py bench --json out.json # قياس أداء البدائيات

تحذيرات صريحة (اقرأها قبل أي استخدام حقيقي):
  * هذا مرجع تعليمي: ينقصه تدقيق مستقل، واختبار ثبات زمني على منصتك، وإدارة مفاتيح
    حقيقية (HSM/Keystore)، وإلغاء صفر فعّال للذاكرة (Python لا يضمنه)، وإدارة شهادات.
  * في الإنتاج استخدم تنفيذات مدققة: OpenSSL 3.5+/BoringSSL/AWS-LC (X25519MLKEM768
    المركّب)، Go 1.24+ crypto/mlkem، Rust libcrux-ml-kem (مُتحقق منه رسمياً)،
    libsodium، Tink، أو بروتوكولات جاهزة: TLS 1.3 مع X25519MLKEM768، HPKE، MLS.
  * مُدمِج X-Wing هنا مطابق لصيغة المسودة draft-connolly-cfrg-xwing-kem كما هو معروف،
    لكن ثوابت الاختبار المنشورة لم تُجرَّب هنا (تعذّر جلب المسودة) — تحقق منها قبل الاعتماد.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import platform
import statistics
import struct
import sys
import time

from cryptography import __version__ as _cryptography_version
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305, AESGCM, AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand

VERSION = "1.0"
SUITE_ID = b"hqc1"            # مُعرّف الجناح: يدخل في كل استدعاء KDF (فصل النطاقات)
PROTOCOL_VERSION = 1

# ---- ثوابت الأحجام (بايت) ----
MLKEM768_PK_LEN = 1184
MLKEM768_CT_LEN = 1088
X25519_LEN = 32
XWING_SEED_LEN = 96
XWING_PK_LEN = MLKEM768_PK_LEN + X25519_LEN          # 1216
XWING_CT_LEN = MLKEM768_CT_LEN + X25519_LEN          # 1120
HASH_LEN = 32
NONCE_LEN = 32
MAX_SKIP = 128                # أقصى رسائل "متأخرة" تُستوعب قبل إلزام إعادة مصافحة
MAX_PLAINTEXT = 16 * 1024 * 1024

SIG_ALG = {"mldsa65": 1, "ed25519": 2}
AEAD_SUITE = {"aes256-gcm-siv": 1, "xchacha20poly1305": 2, "aes256-gcm": 3}
AEAD_NAME = {v: k for k, v in AEAD_SUITE.items()}
SIG_NAME = {v: k for k, v in SIG_ALG.items()}

# OWASP Password Storage Cheat Sheet (الحدود الدنيا الحالية لـ Argon2id)
ARGON2_MEMORY_KIB = 19456      # 19 MiB
ARGON2_TIME_COST = 2
ARGON2_PARALLELISM = 1


# ============================================================================
# 0) عناصر مساعدة: عشوائية، تصفير (أفضل جهد)، ترميز
# ============================================================================
class ProtocolError(Exception):
    """خطأ بروتوكول/صيغة أو فشل تحقق: يجب على المستدعي إسقاط الجلسة."""


def random_bytes(n: int) -> bytes:
    """os.urandom يستدعي getrandom(2) في لينكس (CSPRNG من نواة النظام)."""
    b = os.urandom(n)
    # فحص صحة بسيط (لا يُغني عن فحص SP 800-90B): الطول صحيح وليس كله أصفاراً
    if len(b) != n or (n >= 16 and not any(b)):
        raise RuntimeError("entropy source health check failed")
    return b


def zero(b) -> None:
    """أفضل جهد لتصفير bytearray. لاحظ: bytes غير قابلة للتصفير في Python."""
    if isinstance(b, bytearray):
        for i in range(len(b)):
            b[i] = 0


def u8(n: int) -> bytes:
    return bytes([n])


def u16be(n: int) -> bytes:
    return n.to_bytes(2, "big")


def u64be(n: int) -> bytes:
    return n.to_bytes(8, "big")


def lp(*parts: bytes) -> bytes:
    """ترميز غير ملتبس (length-prefixed) لرسائل المصافحة — يمنع التفسيرات المتعددة."""
    out = bytearray()
    for p in parts:
        out += u16be(len(p)) + p
    return bytes(out)


def unlp(buf: bytes, count: int) -> list[bytes]:
    """فك ترميز lp مع فحص صارم للحدود (رفض أي بايت زائد أو ناقص)."""
    out, i = [], 0
    for _ in range(count):
        if i + 2 > len(buf):
            raise ProtocolError("truncated message")
        n = int.from_bytes(buf[i:i + 2], "big")
        i += 2
        if i + n > len(buf):
            raise ProtocolError("truncated field")
        out.append(buf[i:i + n])
        i += n
    if i != len(buf):
        raise ProtocolError("trailing bytes in message")
    return out


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    return hmac.compare_digest(a, b)


# ============================================================================
# 1) مُدمِج KEM هجين على نمط X-Wing: ML-KEM-768 + X25519 ثم SHA3-256
# ============================================================================
def _x25519_keypair_from_seed(seed32: bytes):
    if len(seed32) != 32:
        raise ValueError("x25519 seed must be 32 bytes")
    sk = x25519.X25519PrivateKey.from_private_bytes(seed32)
    return sk, sk.public_key().public_bytes_raw()


class XWingPrivateKey:
    """sk = dk_M || sk_X ؛ المفتاح العمومي pk = ek_M || pk_X."""

    def __init__(self, sk_m, sk_x, pk_x: bytes):
        self._sk_m, self._sk_x, self._pk_x = sk_m, sk_x, pk_x

    @classmethod
    def generate(cls, seed: bytes | None = None):
        """deriveKeyPair(seed[96]): seed[0:32] → X25519 ، seed[32:64]=d ، seed[64:96]=z → ML-KEM."""
        if seed is None:
            seed = random_bytes(XWING_SEED_LEN)
        if len(seed) != XWING_SEED_LEN:
            raise ValueError("seed must be 96 bytes")
        sk_x, pk_x = _x25519_keypair_from_seed(seed[0:32])
        sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed[32:96])   # (d || z) per FIPS 203
        return cls(sk_m, sk_x, pk_x)

    def public_key(self) -> "XWingPublicKey":
        return XWingPublicKey(self._sk_m.public_key(), self._pk_x)

    def decapsulate(self, ct: bytes) -> bytes:
        """FIPS 203 يوفّر «رفضاً ضمنياً»: نص مشفّر مُعدَّل يعطي سِرّاً عشوائياً زائفاً
        بدل استثناء؛ لذلك يُكشف التلاعب لاحقاً عند التحقق من finished."""
        if len(ct) != XWING_CT_LEN:
            raise ProtocolError("bad x-wing ciphertext length")
        ct_m, pk_e = ct[:MLKEM768_CT_LEN], ct[MLKEM768_CT_LEN:]
        ss_m = self._sk_m.decapsulate(ct_m)
        try:
            ss_x = self._sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(pk_e))
        except Exception as exc:                # نقطة صغيرة الترتيب → مخرَج صفري → رفض
            raise ProtocolError("invalid ephemeral x25519 key") from exc
        return hashlib.sha3_256(ss_m + ss_x + pk_e + self._pk_x).digest()


class XWingPublicKey:
    def __init__(self, pk_m, pk_x: bytes):
        if len(pk_x) != X25519_LEN:
            raise ValueError("bad x25519 public key length")
        self._pk_m, self._pk_x = pk_m, pk_x

    @classmethod
    def from_bytes(cls, b: bytes):
        if len(b) != XWING_PK_LEN:
            raise ProtocolError("bad x-wing public key length")
        return cls(mlkem.MLKEM768PublicKey.from_public_bytes(b[:MLKEM768_PK_LEN]), b[MLKEM768_PK_LEN:])

    def to_bytes(self) -> bytes:
        return self._pk_m.public_bytes_raw() + self._pk_x

    def encapsulate(self, seed: bytes | None = None):
        """يعيد (shared_secret 32B, ciphertext 1120B)."""
        if seed is None:
            seed = random_bytes(32)
        if len(seed) != 32:
            raise ValueError("encapsulation seed must be 32 bytes")
        ss_m, ct_m = self._pk_m.encapsulate()   # FIPS 203 Encaps: ss_M (32) ثم ct_M (1088)
        sk_e, pk_e = _x25519_keypair_from_seed(seed)
        try:
            ss_x = sk_e.exchange(x25519.X25519PublicKey.from_public_bytes(self._pk_x))
        except Exception as exc:
            raise ProtocolError("bad x-wing public key (small-order point)") from exc
        ss = hashlib.sha3_256(ss_m + ss_x + pk_e + self._pk_x).digest()
        return ss, ct_m + pk_e


# ============================================================================
# 2) جدول المفاتيح: HKDF-SHA-256 مع فصل نطاقات على نمط TLS 1.3
# ============================================================================
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=HASH_LEN, salt=salt, info=b"").derive(ikm)


def hkdf_expand_sha256(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand (RFC 5869 §3.3) التنفيذي بـ hmac.digest — خرجه مطابق بايتياً لمكتبة OpenSSL.
    تحسين أداء فقط (أقل كلفة إنشاء كائنات) بلا أي تغيير في الخرج أو الأمان."""
    if length <= 0 or length > 255 * HASH_LEN:
        raise ValueError("invalid HKDF-Expand length")
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.digest(prk, t + info + bytes([i]), "sha256")
        okm += t
        i += 1
    return okm[:length]


def expand_label(secret: bytes, label: bytes, context: bytes, length: int) -> bytes:
    """HKDF-Expand-Label(secret, label, context, length) مع SUITE_ID داخل الوسم."""
    full_label = SUITE_ID + b" " + label
    hkdf_label = (u16be(length) + u8(len(full_label)) + full_label
                 + u8(len(context)) + context)
    return hkdf_expand_sha256(secret, hkdf_label, length)


def derive_secret(secret: bytes, label: bytes, th: bytes) -> bytes:
    return expand_label(secret, label, th, HASH_LEN)


def kdf_ck(ck: bytes):
    """Signal KDF_CK: يعيد (message_key, next_chain_key)."""
    return hmac.digest(ck, b"\x01", "sha256"), hmac.digest(ck, b"\x02", "sha256")


# ============================================================================
# 3) AEAD: واجهة موحّدة، مفتاح 32 بايت، نونس حتمي مشتق من مفتاح الرسالة
# ============================================================================
class _AesGcmSiv:
    name = "aes256-gcm-siv"
    nonce_len = 12

    @staticmethod
    def encrypt(key, nonce, pt, aad):
        return AESGCMSIV(key).encrypt(nonce, pt, aad)

    @staticmethod
    def decrypt(key, nonce, ct, aad):
        return AESGCMSIV(key).decrypt(nonce, ct, aad)


class _XChaCha:
    name = "xchacha20poly1305"
    nonce_len = 24

    @staticmethod
    def encrypt(key, nonce, pt, aad):
        from nacl.bindings.crypto_aead import crypto_aead_xchacha20poly1305_ietf_encrypt
        return crypto_aead_xchacha20poly1305_ietf_encrypt(pt, aad, nonce, key)

    @staticmethod
    def decrypt(key, nonce, ct, aad):
        from nacl.bindings.crypto_aead import crypto_aead_xchacha20poly1305_ietf_decrypt
        try:
            return crypto_aead_xchacha20poly1305_ietf_decrypt(ct, aad, nonce, key)
        except Exception as exc:
            raise ProtocolError("AEAD authentication failed") from exc


class _AesGcm:
    """AES-256-GCM مقبول هنا فقط لأن كل مفتاح رسالة فريد (زوج (key, nonce) لا يتكرر).
    لا تستخدم GCM بنونس عشوائي لأكثر من 2^32 رسالة لنفس المفتاح."""

    name = "aes256-gcm"
    nonce_len = 12

    @staticmethod
    def encrypt(key, nonce, pt, aad):
        return AESGCM(key).encrypt(nonce, pt, aad)

    @staticmethod
    def decrypt(key, nonce, ct, aad):
        try:
            return AESGCM(key).decrypt(nonce, ct, aad)
        except Exception as exc:
            raise ProtocolError("AEAD authentication failed") from exc


AEADS = {1: _AesGcmSiv, 2: _XChaCha, 3: _AesGcm}


# ============================================================================
# 4) هوية طويلة المدى: ML-DSA-65 (FIPS 204) افتراضياً، Ed25519 خيار
# ============================================================================
class Identity:
    def __init__(self, alg: int, private):
        self.alg = alg
        self._sk = private

    @classmethod
    def generate(cls, alg_name: str = "mldsa65"):
        alg = SIG_ALG[alg_name]
        sk = mldsa.MLDSA65PrivateKey.generate() if alg == 1 else ed25519.Ed25519PrivateKey.generate()
        return cls(alg, sk)

    @classmethod
    def from_seed(cls, alg: int, seed: bytes):
        if alg == 1:
            return cls(alg, mldsa.MLDSA65PrivateKey.from_seed_bytes(seed))
        if alg == 2:
            return cls(alg, ed25519.Ed25519PrivateKey.from_private_bytes(seed))
        raise ValueError("unknown signature algorithm")

    def seed_bytes(self) -> bytes:
        return self._sk.private_bytes_raw()

    def public_bytes(self) -> bytes:
        return self._sk.public_key().public_bytes_raw()

    def sign(self, data: bytes, context: bytes) -> bytes:
        if self.alg == 1:
            return self._sk.sign(data, context)
        return self._sk.sign(SUITE_ID + context + data)   # ربط يدوي بالسياق

    def verify_with(self, signature: bytes, data: bytes, context: bytes) -> bool:
        return verify_remote(signature, data, context, self.alg, self.public_bytes())


def verify_remote(signature: bytes, data: bytes, context: bytes, alg: int, pub: bytes) -> bool:
    """تحقق بمفتاح عمومي بعيد. يعيد False عند أي فشل (لا استثناءات تتسرّب)."""
    try:
        if alg == SIG_ALG["mldsa65"]:
            mldsa.MLDSA65PublicKey.from_public_bytes(pub).verify(signature, data, context)
        elif alg == SIG_ALG["ed25519"]:
            ed25519.Ed25519PublicKey.from_public_bytes(pub).verify(signature, SUITE_ID + context + data)
        else:
            return False
        return True
    except Exception:
        return False


# ============================================================================
# 5) طبقة السجلات: ratchet متماثل، مفتاح فريد لكل رسالة، رفض إعادة التشغيل
# ============================================================================
HEADER_LEN = 9   # direction (1) || seq (8)


class RecordSender:
    def __init__(self, chain_key: bytes, aead_id: int, direction: int, label: bytes):
        self._ck = bytearray(chain_key)
        self.aead = AEADS[aead_id]
        self.aead_id = aead_id
        self.direction = direction
        self.label = label
        self.seq = 0

    def _derive(self, seq: int):
        mk, next_ck = kdf_ck(bytes(self._ck))
        self._ck[:] = next_ck
        ctx = self.label + u64be(seq)
        return expand_label(mk, b"msg key", ctx, 32), expand_label(mk, b"msg iv", ctx, self.aead.nonce_len)

    def seal(self, plaintext: bytes) -> bytes:
        if len(plaintext) > MAX_PLAINTEXT:
            raise ValueError("plaintext too large")
        key, nonce = self._derive(self.seq)
        header = u8(self.direction) + u64be(self.seq)
        ct = self.aead.encrypt(key, nonce, plaintext, header)
        self.seq += 1
        return header + ct

    def wipe(self):
        zero(self._ck)


class RecordReceiver:
    def __init__(self, chain_key: bytes, aead_id: int, direction: int, label: bytes, max_skip=MAX_SKIP):
        self._ck = bytearray(chain_key)
        self.aead = AEADS[aead_id]
        self.direction = direction
        self.label = label
        self.next_seq = 0
        self.skipped: dict[int, tuple[bytes, bytes]] = {}
        self.max_skip = max_skip
        self.replays_rejected = 0

    def _derive(self, seq: int):
        mk, next_ck = kdf_ck(bytes(self._ck))
        self._ck[:] = next_ck
        ctx = self.label + u64be(seq)
        return expand_label(mk, b"msg key", ctx, 32), expand_label(mk, b"msg iv", ctx, self.aead.nonce_len)

    def open(self, record: bytes) -> bytes:
        if len(record) < HEADER_LEN:
            raise ProtocolError("record too short")
        direction, seq = record[0], int.from_bytes(record[1:HEADER_LEN], "big")
        if direction != self.direction:
            raise ProtocolError("wrong direction")
        if seq in self.skipped:
            key, nonce = self.skipped.pop(seq)
        elif seq == self.next_seq:
            key, nonce = self._derive(seq)
            self.next_seq += 1
        elif seq < self.next_seq:
            self.replays_rejected += 1
            raise ProtocolError(f"replay/old message rejected (seq={seq}, next={self.next_seq})")
        else:
            if seq - self.next_seq >= self.max_skip:
                raise ProtocolError("too many skipped messages; re-handshake required")
            while self.next_seq < seq:          # نُدفع السلسلة ونحفظ مفاتيح الرسائل الفائتة
                self.skipped[self.next_seq] = self._derive(self.next_seq)
                self.next_seq += 1
            key, nonce = self._derive(seq)
            self.next_seq += 1
        try:
            return self.aead.decrypt(key, nonce, record[HEADER_LEN:], record[:HEADER_LEN])
        except Exception as exc:
            raise ProtocolError("AEAD authentication failed") from exc

    def wipe(self):
        zero(self._ck)
        self.skipped.clear()


# ============================================================================
# 6) المصافحة (1-RTT): X-Wing هجين + توقيع + تأكيد مفتاح (finished)
# ============================================================================
SERVER_HELLO_CTX = b"server hello"


class Initiator:
    """الطرف المُبدِئ. يحتاج مفتاح المستجيب العمومي مُثبَّتاً مسبقاً (pinning)."""

    def __init__(self, responder_public: bytes, sig_alg: int, aead_id: int = 1):
        self.peer_pub, self.peer_alg, self.aead_id = responder_public, sig_alg, aead_id
        self.nonce_i = random_bytes(NONCE_LEN)
        self.client_hello = lp(u8(PROTOCOL_VERSION), u8(aead_id), self.nonce_i)

    def on_server_hello(self, msg: bytes):
        nonce_r, pk_xwing, sig = unlp(msg, 3)
        if len(nonce_r) != NONCE_LEN or len(pk_xwing) != XWING_PK_LEN:
            raise ProtocolError("bad ServerHello")
        unsigned = lp(nonce_r, pk_xwing)
        th0 = sha256(self.client_hello + unsigned)
        if not verify_remote(sig, th0, SERVER_HELLO_CTX, self.peer_alg, self.peer_pub):
            raise ProtocolError("ServerHello signature invalid (MITM / wrong pinned key)")
        self._pk_r = XWingPublicKey.from_bytes(pk_xwing)
        self._nonce_r, self._th0 = nonce_r, th0

    def client_kex(self) -> bytes:
        ss, ct = self._pk_r.encapsulate()
        self._hs = hkdf_extract(self.nonce_i + self._nonce_r, ss)
        fin_i = hmac_sha256(derive_secret(self._hs, b"fin i", self._th0), self._th0)
        msg = lp(ct, fin_i)
        self._th2 = sha256(self._th0 + msg)
        self._establish()
        return msg

    def on_server_finished(self, msg: bytes):
        expect = hmac_sha256(derive_secret(self._hs, b"fin r", self._th2), self._th2)
        if len(msg) != HASH_LEN or not ct_equal(expect, msg):
            raise ProtocolError("ServerFinished mismatch")

    def _establish(self):
        master = derive_secret(self._hs, b"master", self._th2)
        self.send = RecordSender(derive_secret(master, b"c2s init", self._th2), self.aead_id, 1, b"c2s")
        self.recv = RecordReceiver(derive_secret(master, b"s2c init", self._th2), self.aead_id, 0, b"s2c")


class Responder:
    """الطرف المستجيب: يملك هوية توقيع طويلة المدى، ويولّد مفتاح X-Wing سرياً لكل جلسة."""

    def __init__(self, identity: Identity, aead_id: int = 1):
        self.id = identity
        self.aead_id = aead_id

    def on_client_hello(self, msg: bytes) -> bytes:
        ver, aead, nonce_i = unlp(msg, 3)
        if ver != u8(PROTOCOL_VERSION):
            raise ProtocolError("unsupported protocol version")
        if aead != u8(self.aead_id):
            raise ProtocolError("unsupported AEAD suite")
        self.client_hello, self._nonce_i = msg, nonce_i
        self._xw = _xwing_generate()
        self._nonce_r = random_bytes(NONCE_LEN)
        self._pk_bytes = self._xw.public_key().to_bytes()
        self._th0 = sha256(self.client_hello + lp(self._nonce_r, self._pk_bytes))
        sig = self.id.sign(self._th0, SERVER_HELLO_CTX)
        return lp(self._nonce_r, self._pk_bytes, sig)

    def on_client_kex(self, msg: bytes) -> bytes:
        ct, fin_i = unlp(msg, 2)
        ss = self._xw.decapsulate(ct)
        hs = hkdf_extract(self._nonce_i + self._nonce_r, ss)
        expect = hmac_sha256(derive_secret(hs, b"fin i", self._th0), self._th0)
        if len(fin_i) != HASH_LEN or not ct_equal(expect, fin_i):
            raise ProtocolError("ClientFinished mismatch (tampered ciphertext or forgery)")
        self._hs = hs
        self._th2 = sha256(self._th0 + msg)
        self._establish()
        return hmac_sha256(derive_secret(self._hs, b"fin r", self._th2), self._th2)

    def _establish(self):
        master = derive_secret(self._hs, b"master", self._th2)
        self.send = RecordSender(derive_secret(master, b"s2c init", self._th2), self.aead_id, 0, b"s2c")
        self.recv = RecordReceiver(derive_secret(master, b"c2s init", self._th2), self.aead_id, 1, b"c2s")


def _xwing_generate() -> XWingPrivateKey:
    """مفتاح X-Wing سري ولّادته عشوائية جديدة (epoch) — يُولَّد لكل مصافحة."""
    return XWingPrivateKey.generate(random_bytes(XWING_SEED_LEN))


# ============================================================================
# 7) اشتقاق من أسرار منخفضة الإنتروبيا: Argon2id بمعاملات OWASP
# ============================================================================
def argon2id_key(secret: bytes, salt: bytes, out_len: int = 32) -> bytes:
    from argon2.low_level import Type, hash_secret_raw
    if len(salt) < 16:
        raise ValueError("salt must be >= 16 bytes (random)")
    return hash_secret_raw(secret, salt, ARGON2_TIME_COST, ARGON2_MEMORY_KIB, ARGON2_PARALLELISM,
                            out_len, Type.ID)


# ============================================================================
# 8) الاختبارات: موجبة (KAT/مطابقة بين تنفيذين) وسلبية (هجمات يجب أن تفشل)
# ============================================================================
class _T:
    def __init__(self):
        self.passed, self.failed, self.rows = 0, 0, []

    def run(self, name, fn):
        try:
            fn()
            self.passed += 1
            self.rows.append((name, "PASS", ""))
            print(f"  [PASS] {name}")
        except Exception as exc:  # noqa: BLE001
            self.failed += 1
            self.rows.append((name, "FAIL", f"{type(exc).__name__}: {exc}"))
            print(f"  [FAIL] {name} -> {type(exc).__name__}: {exc}")


def _expect_fail(fn, exc=ProtocolError):
    try:
        fn()
    except exc:
        return
    raise AssertionError("attack unexpectedly succeeded")


def _pair(aead_id=1, sig="mldsa65"):
    server_id = Identity.generate(sig)
    resp = Responder(server_id, aead_id)
    init = Initiator(server_id.public_bytes(), SIG_ALG[sig], aead_id)
    return server_id, resp, init


def _handshake(aead_id=1, sig="mldsa65"):
    server_id, resp, init = _pair(aead_id, sig)
    sh = resp.on_client_hello(init.client_hello)
    init.on_server_hello(sh)
    ck = init.client_kex()
    fin_r = resp.on_client_kex(ck)
    init.on_server_finished(fin_r)
    return server_id, resp, init


def test_hkdf_rfc5869_tc1():
    okm = HKDF(algorithm=hashes.SHA256(), length=42,
               salt=bytes.fromhex("000102030405060708090a0b0c"),
               info=bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")).derive(b"\x0b" * 22)
    exp = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    assert okm.hex() == exp, okm.hex()


def test_expand_label_matches_library():
    for i in range(120):
        secret, label, ctx = random_bytes(32), random_bytes(1 + i % 20), random_bytes(i % 40)
        length = 1 + (i * 7) % 100
        full_label = SUITE_ID + b" " + label
        info = u16be(length) + u8(len(full_label)) + full_label + u8(len(ctx)) + ctx
        lib = HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(secret)
        assert expand_label(secret, label, ctx, length) == lib


def test_x25519_cross_impl():
    from nacl.bindings.crypto_scalarmult import crypto_scalarmult, crypto_scalarmult_base
    a, b = random_bytes(32), random_bytes(32)
    ka, pa = _x25519_keypair_from_seed(a)
    kb, pb = _x25519_keypair_from_seed(b)
    assert pa == crypto_scalarmult_base(a) and pb == crypto_scalarmult_base(b)
    assert ka.exchange(x25519.X25519PublicKey.from_public_bytes(pb)) == crypto_scalarmult(a, pb)
    assert kb.exchange(x25519.X25519PublicKey.from_public_bytes(pa)) == crypto_scalarmult(b, pa)


def test_mlkem_cross_impl():
    try:
        from kyber_py.ml_kem import ML_KEM_768
    except Exception as exc:  # noqa: BLE001
        raise AssertionError("kyber-py not installed (optional)") from exc
    d, z = random_bytes(32), random_bytes(32)
    sk = mlkem.MLKEM768PrivateKey.from_seed_bytes(d + z)
    ek_k, dk_k = ML_KEM_768.key_derive(d + z)
    assert sk.public_key().public_bytes_raw() == ek_k
    ss_o, ct_o = sk.public_key().encapsulate()
    assert ML_KEM_768.decaps(dk_k, ct_o) == ss_o
    ss_k, ct_k = ML_KEM_768.encaps(ek_k)
    assert sk.decapsulate(ct_k) == ss_k


def test_chacha20poly1305_cross_impl():
    from nacl.bindings.crypto_aead import crypto_aead_chacha20poly1305_ietf_encrypt
    key, nonce, pt, aad = random_bytes(32), random_bytes(12), random_bytes(300), b"hdr"
    ours = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
    theirs = crypto_aead_chacha20poly1305_ietf_encrypt(pt, aad, nonce, key)
    assert ours == theirs


def test_xwing_roundtrip_and_tamper():
    sk = _xwing_generate()
    ss1, ct = sk.public_key().encapsulate(random_bytes(32))
    assert sk.decapsulate(ct) == ss1
    bad = bytearray(ct); bad[5] ^= 1
    assert sk.decapsulate(bytes(bad)) != ss1          # رفض ضمني: سِرّ مختلف => finished سيفشل


def test_handshake_roundtrip():
    for aead_id in (1, 2, 3):
        _, resp, init = _handshake(aead_id)
        c1 = init.send.seal(b"hello from initiator")
        assert resp.recv.open(c1) == b"hello from initiator"
        c2 = resp.send.seal(b"hello from responder")
        assert init.recv.open(c2) == b"hello from responder"


def test_records_out_of_order_and_replay():
    _, resp, init = _handshake()
    recs = [init.send.seal(f"m{i}".encode()) for i in range(5)]
    assert resp.recv.open(recs[2]) == b"m2"      # خارج الترتيب
    assert resp.recv.open(recs[0]) == b"m0"
    assert resp.recv.open(recs[1]) == b"m1"
    assert resp.recv.open(recs[4]) == b"m4"
    assert resp.recv.open(recs[3]) == b"m3"
    _expect_fail(lambda: resp.recv.open(recs[1]))  # إعادة تشغيل
    assert resp.recv.replays_rejected == 1


def test_records_tamper_and_cross_session():
    _, resp, init = _handshake()
    _, resp2, init2 = _handshake()
    rec = init.send.seal(b"secret")
    for pos in (0, 9, len(rec) - 1):            # العنوان، أول بايت من النص، والوسم
        bad = bytearray(rec); bad[pos] ^= 1
        _expect_fail(lambda b=bytes(bad): resp.recv.open(b))
    _expect_fail(lambda: resp2.recv.open(rec))  # مفاتيح جلسة أخرى
    _expect_fail(lambda: init2.recv.open(rec))  # الاتجاه/السلسلة الخاطئة


def test_unique_key_per_message():
    seen = {}

    class Spy(RecordSender):          # نلتقط المفاتيح المشتقة للتحقق من فرادتها
        def _derive(self, seq):
            k, n = super()._derive(seq)
            seen[seq] = (k, n)
            return k, n

    _, resp, init = _handshake()
    s = Spy(bytes(init.send._ck), init.send.aead_id, 1, b"c2s")
    n = 2000
    for i in range(n):
        r = s.seal(b"same plaintext")             # نفس النص 2000 مرة ⇒ 2000 شفرة مختلفة
        assert resp.recv.open(r) == b"same plaintext"
    assert len({k for k, _ in seen.values()}) == n
    assert len({v for _, v in seen.values()}) == n


def test_attacks_on_handshake():
    # (أ) MITM يستبدل المفتاح السري في ServerHello مع إبقاء التوقيع
    server_id, resp, init = _pair()
    sh = resp.on_client_hello(init.client_hello)
    a, b, c = unlp(sh, 3)
    forged = lp(a, bytes([b[0] ^ 1]) + b[1:], c)
    _expect_fail(lambda: init.on_server_hello(forged))
    # (ب) إعادة تشغيل ServerHello أمام ClientHello جديد (nonce مختلف)
    _, resp_b, init_b = _pair()
    _expect_fail(lambda: init_b.on_server_hello(sh))
    # (ج) تعديل نص X-Wing المشفّر في ClientKex
    _, resp_c, init_c = _pair()
    init_c.on_server_hello(resp_c.on_client_hello(init_c.client_hello))
    ck = init_c.client_kex()
    f1, f2 = unlp(ck, 2)
    bad = lp(f1[:-1] + bytes([f1[-1] ^ 1]), f2)
    _expect_fail(lambda: resp_c.on_client_kex(bad))
    # (د) خفض النسخة/الجناح (downgrade)
    _, resp_d, init_d = _pair()
    init_d.client_hello = lp(u8(99), u8(1), init_d.nonce_i)
    _expect_fail(lambda: resp_d.on_client_hello(init_d.client_hello))
    # (هـ) مفتاح مثبّت خاطئ
    other = Identity.generate()
    init_e = Initiator(other.public_bytes(), SIG_ALG["mldsa65"], 1)
    resp_e = Responder(server_id, 1)
    _expect_fail(lambda: init_e.on_server_hello(resp_e.on_client_hello(init_e.client_hello)))


def test_nonce_misuse_gcm_vs_siv():
    key, nonce = random_bytes(32), random_bytes(12)
    p1, p2 = b"attack at dawn..!", b"attack at dusk..!"
    c1 = AESGCM(key).encrypt(nonce, p1, None)
    c2 = AESGCM(key).encrypt(nonce, p2, None)
    x = bytes(a ^ b for a, b in zip(c1, c2))             # C1 xor C2 = P1 xor P2
    assert bytes(a ^ b for a, b in zip(x, p1)) == p2     # معرفة P1 تكشف P2
    s1 = AESGCMSIV(key).encrypt(nonce, p1, None)
    s2 = AESGCMSIV(key).encrypt(nonce, p2, None)
    y = bytes(a ^ b for a, b in zip(s1, s2))
    assert bytes(a ^ b for a, b in zip(y, p1)) != p2      # لا علاقة XOR مباشرة
    assert s1[:len(p1)] == AESGCMSIV(key).encrypt(nonce, p1, None)[:len(p1)]  # حتمي لنفس (k,n,p)


def test_argon2():
    salt = random_bytes(16)
    k1 = argon2id_key(b"correct horse battery staple", salt)
    k2 = argon2id_key(b"correct horse battery staple", salt)
    assert k1 == k2 and len(k1) == 32
    assert argon2id_key(b"correct horse battery staple", random_bytes(16)) != k1


def selftest():
    t = _T()
    print("== الاختبارات الموجبة (KAT / مطابقة بين تنفيذين) ==")
    t.run("HKDF-SHA-256 RFC 5869 Test Case 1", test_hkdf_rfc5869_tc1)
    t.run("HKDF-Expand السريع مطابق بايتياً لمكتبة OpenSSL (120 حالة)", test_expand_label_matches_library)
    t.run("X25519: OpenSSL مقابل libsodium (مفتاح عمومي + سِر مشترك)", test_x25519_cross_impl)
    t.run("ML-KEM-768: OpenSSL مقابل kyber-py (توليد + encaps + decaps)", test_mlkem_cross_impl)
    t.run("ChaCha20-Poly1305: OpenSSL مقابل libsodium (تطابق الشفرات)", test_chacha20poly1305_cross_impl)
    t.run("X-Wing: encaps/decaps + كشف تلاعب النص المشفّر", test_xwing_roundtrip_and_tamper)
    print("== البروتوكول ==")
    t.run("مصافحة 1-RTT + تبادل رسائل (AES-GCM-SIV / XChaCha20 / AES-GCM بمفاتيح فريدة)", test_handshake_roundtrip)
    t.run("سجلات: خارج الترتيب مقبول، وإعادة التشغيل مرفوضة", test_records_out_of_order_and_replay)
    t.run("سجلات: تلاعب/جلسة أخرى/اتجاه خاطئ ⇒ رفض", test_records_tamper_and_cross_session)
    t.run("2000 رسالة: كل مفتاح رسالة فريد (لا إعادة استخدام نونس/مفتاح)", test_unique_key_per_message)
    print("== الهجمات (يجب أن تفشل) ==")
    t.run("MITM: استبدال المفتاح، إعادة تشغيل ServerHello، تلاشان ClientKex، خفض، مفتاح خاطئ",
          test_attacks_on_handshake)
    t.run("إعادة استخدام النونس: AES-GCM يسرّب XOR النصوص، AES-GCM-SIV لا يسرّبه", test_nonce_misuse_gcm_vs_siv)
    print("== اشتقاق المفاتيح ==")
    t.run("Argon2id (OWASP): حتمي لنفس الملح، مختلف لملح آخر", test_argon2)
    print(f"\nالنتيجة: {t.passed} ناجح، {t.failed} فاشل")
    return t


# ============================================================================
# 9) عرض توضيحي + قياس أداء
# ============================================================================
def demo():
    print("\n=== 1) المصافحة (1-RTT) بمكوّنات معيارية فقط ===")
    server_id = Identity.generate("mldsa65")
    resp, init = Responder(server_id, 1), Initiator(server_id.public_bytes(), SIG_ALG["mldsa65"], 1)
    t0 = time.perf_counter()
    sh = resp.on_client_hello(init.client_hello)
    init.on_server_hello(sh)
    ck = init.client_kex()
    fin = resp.on_client_kex(ck)
    init.on_server_finished(fin)
    hs_ms = (time.perf_counter() - t0) * 1000
    print(f"ClientHello {len(init.client_hello)}B | ServerHello {len(sh)}B | ClientKex {len(ck)}B | "
          f"ServerFinished {len(fin)}B | الزمن {hs_ms:.1f} ms")
    print("== 2) الرسائل ==")
    r = init.send.seal("السلام عليكم — رسالة مشفّرة بقناة هجينة".encode())
    print(f"سجل ({len(r)} بايت) ⇒ {resp.recv.open(r).decode()}")
    r2 = resp.send.seal("وصلت الرسالة".encode())
    print(f"سجل عائد ({len(r2)} بايت) ⇒ {init.recv.open(r2).decode()}")
    print("== 3) الهجمات تفشل ==")
    _, _, init_other = _handshake()            # جلسة مستقلة بمفاتيح مختلفة
    r_new = init.send.seal("رسالة ثانية".encode())
    cases = (("تلاعب ببايت واحد من جسم الشفرة", r_new[:20] + bytes([r_new[20] ^ 1]) + r_new[21:]),
             ("إعادة تشغيل سجل قديم", r),
             ("سجل من جلسة أخرى (مفاتيح مختلفة)", init_other.send.seal(b"x")),
             ("تلاعب بعنوان التسلسل", r_new[:1] + bytes([r_new[1] ^ 1]) + r_new[2:]))
    for title, bad in cases:
        try:
            resp.recv.open(bad)
            print(f"  {title}: قُبل (غير متوقع!)")
        except ProtocolError as e:
            print(f"  {title}: مرفوض — {e}")
    print("== 4) إعادة استخدام النونس: AES-GCM مقابل AES-GCM-SIV ==")
    key, nonce = random_bytes(32), random_bytes(12)
    p1, p2 = b"attack at dawn..!", b"attack at dusk..!"
    c1, c2 = AESGCM(key).encrypt(nonce, p1, None), AESGCM(key).encrypt(nonce, p2, None)
    rec = bytes(a ^ b ^ x for a, b, x in zip(c1, c2, p1))
    print(f"  AES-GCM  (نفس المفتاح+النونس): XOR النصين واستعادة P2 من P1 المعروف ⇒ {rec!r}")
    s1, s2 = AESGCMSIV(key).encrypt(nonce, p1, None), AESGCMSIV(key).encrypt(nonce, p2, None)
    rec2 = bytes(a ^ b ^ x for a, b, x in zip(s1, s2, p1))
    print(f"  AES-GCM-SIV (نفس الظروف): نفس العملية ⇒ {rec2!r} (ضجيج، لا معلومة)")
    print("== 5) لماذا هذا «يصعب على الـ AI» ==")
    print("  • لا نونس يديرها المبرمج (مشتق من مفتاح فريد لكل رسالة) ⇒ يُقصى أشيع خطأ عملي.")
    print("  • كل مفاتيح AEAD مُشتقّة عبر HKDF (الصدارة معيارية) ولا يوجد تخمين للخوارزمية.")
    print("  • المصافحة مُوقَّعة وتؤكد المفاتيح؛ أي تلاعب أو MITM يُكشف قبل تسرّب بيانات.")
    print("  • ثوابت اختبار موجبة وسلبية في نفس الملف: أي انحراف في التنفيذ يظهر فوراً.")


def _timeit(fn, min_time=0.25, min_iter=5):
    fn()
    n, total = 0, 0.0
    while total < min_time or n < min_iter:
        t0 = time.perf_counter()
        fn()
        total += time.perf_counter() - t0
        n += 1
    return total / n, n


def bench(json_path=None):
    print("\n=== قياس الأداء (أرقام استرشادية لآلة التطوير هذه؛ تختلف بلاحظات بين المعالجات) ===")
    rows = []


    def add(cat, name, us, n):
        rows.append({"category": cat, "primitive": name, "usec_per_op": round(us, 2), "iterations": n})
        print(f"  {cat:<14} {name:<40} {us:>10.2f} µs/op  (n={n})")

    # تجزئة
    for name, h in (("SHA-256", hashlib.sha256), ("SHA3-256", hashlib.sha3_256)):
        buf = random_bytes(1 << 20)
        s, n = _timeit(lambda: h(buf).digest())
        mbps = (1 << 20) / 1e6 / s
        rows.append({"category": "hash", "primitive": f"{name} (1 MiB)", "MBps": round(mbps, 1), "iterations": n})
        print(f"  {'hash':<14} {name + ' (1 MiB)':<40} {mbps:>10.1f} MB/s  (n={n})")

    # AEAD
    aeads = [("AES-256-GCM", lambda k, n, p, a: AESGCM(k).encrypt(n, p, a)),
             ("AES-256-GCM-SIV", lambda k, n, p, a: AESGCMSIV(k).encrypt(n, p, a)),
             ("ChaCha20-Poly1305", lambda k, n, p, a: ChaCha20Poly1305(k).encrypt(n, p, a)),
             ("XChaCha20-Poly1305", _XChaCha.encrypt)]
    for size in (64 * 1024, 1 << 20):
        buf = random_bytes(size)
        for name, fn in aeads:
            k, n = random_bytes(32), random_bytes(24 if "X" in name else 12)
            s, i = _timeit(lambda: fn(k, n, buf, b""))
            mbps = size / 1e6 / s
            label = f"{name} ({size // 1024} KiB)"
            rows.append({"category": "aead", "primitive": label, "MBps": round(mbps, 1), "iterations": i})
            print(f"  {'aead':<14} {label:<40} {mbps:>10.1f} MB/s  (n={i})")

    # KEM / KEX
    s, n = _timeit(mlkem.MLKEM768PrivateKey.generate)
    add("kem", "ML-KEM-768 keygen", s * 1e6, n)
    sk = mlkem.MLKEM768PrivateKey.generate()
    s, n = _timeit(sk.public_key().encapsulate)
    add("kem", "ML-KEM-768 encaps", s * 1e6, n)
    ss, ct = sk.public_key().encapsulate()
    s, n = _timeit(lambda: sk.decapsulate(ct))
    add("kem", "ML-KEM-768 decaps", s * 1e6, n)
    s, n = _timeit(_xwing_generate)
    add("kem", "X-Wing hybrid keygen", s * 1e6, n)
    xw = _xwing_generate()
    xwp, xws = xw.public_key(), random_bytes(32)
    s, n = _timeit(lambda: xwp.encapsulate(xws))
    add("kem", "X-Wing hybrid encaps", s * 1e6, n)
    ss, ct = xwp.encapsulate(xws)
    s, n = _timeit(lambda: xw.decapsulate(ct))
    add("kem", "X-Wing hybrid decaps", s * 1e6, n)
    s, n = _timeit(x25519.X25519PrivateKey.generate)
    add("kem", "X25519 keygen", s * 1e6, n)
    a = x25519.X25519PrivateKey.generate(); b = x25519.X25519PrivateKey.generate()
    s, n = _timeit(lambda: a.exchange(b.public_key()))
    add("kem", "X25519 shared secret", s * 1e6, n)

    # التوقيع
    for name, ident in (("ML-DSA-65", Identity.generate("mldsa65")), ("Ed25519", Identity.generate("ed25519"))):
        msg = random_bytes(32)
        s, n = _timeit(lambda: ident.sign(msg, b"ctx"))
        add("signature", f"{name} sign", s * 1e6, n)
        sig = ident.sign(msg, b"ctx")
        s, n = _timeit(lambda: ident.verify_with(sig, msg, b"ctx"))
        add("signature", f"{name} verify", s * 1e6, n)
        rows[-2]["sizes"] = {"pk": len(ident.public_bytes()), "sig": len(sig)}

    # KDF / Argon2
    ikm, salt = random_bytes(32), random_bytes(32)
    s, n = _timeit(lambda: expand_label(hkdf_extract(salt, ikm), b"x", b"y", 32))
    add("kdf", "HKDF extract+expand (32B)", s * 1e6, n)
    salt16 = random_bytes(16)
    s, n = _timeit(lambda: argon2id_key(b"password", salt16), min_time=0.3, min_iter=2)
    add("kdf", f"Argon2id m={ARGON2_MEMORY_KIB // 1024}MiB t={ARGON2_TIME_COST} p={ARGON2_PARALLELISM}",
        s * 1e6, n)

    # البروتوكول كاملاً
    sid = Identity.generate("mldsa65")

    def full_hs():
        r, i = Responder(sid, 1), Initiator(sid.public_bytes(), 1, 1)
        i.on_server_hello(r.on_client_hello(i.client_hello))
        r.on_client_kex(i.client_kex())
    s, n = _timeit(full_hs)
    add("protocol", "handshake 1-RTT (X-Wing+ML-DSA-65)", s * 1e6, n)
    _, resp, init = _handshake()
    payload = random_bytes(1024)
    s, n = _timeit(lambda: init.send.seal(payload))
    add("protocol", "record seal (1 KiB, AES-GCM-SIV)", s * 1e6, n)
    _, resp2, init2 = _handshake()             # جلسة متزامنة لقياس الفتح بسجلات جديدة
    s2, n2 = _timeit(lambda: resp2.recv.open(init2.send.seal(payload)))
    add("protocol", "record open (1 KiB, AES-GCM-SIV)", (s2 - s) * 1e6, n2)

    info = {"platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version(),
            "cryptography": _cryptography_version, "openssl": __import__("ssl").OPENSSL_VERSION,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "rows": rows}
    if json_path:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(info, f, ensure_ascii=False, indent=2)
        print(f"\nتم حفظ النتائج في {json_path}")
    return info



# ============================================================================
# 10) قياس مركَّز: السرعة والموارد تحت حمل كثيف (دون أي تنازل عن الأمان)
# ============================================================================
def _enc_batch(jobs):
    ae = _AesGcm
    return [ae.encrypt(k, n, pt, hdr) for (k, n, hdr, pt) in jobs]


def _record_cost():
    sizes = (16, 1024, 65536)
    suites = ((1, "AES-256-GCM-SIV"), (3, "AES-256-GCM"))
    rows = []
    for aead_id, sname in suites:
        for size in sizes:
            payload = random_bytes(size)
            _, _, i1 = _handshake(aead_id)
            _, r2, i2 = _handshake(aead_id)
            s, _ = _timeit(lambda: i1.send.seal(payload), min_time=0.15)
            s2, _ = _timeit(lambda: r2.recv.open(i2.send.seal(payload)), min_time=0.15)
            rows.append({"suite": sname, "size": size, "seal_us": round(s * 1e6, 2),
                         "open_us": round((s2 - s) * 1e6, 2)})
    return rows


def _parallel():
    """المفاتيح تُشتق تتابعياً (ratchet) ثم تشفير AEAD مستقل لكل سجل فيُوزَّع."""
    from concurrent.futures import ThreadPoolExecutor
    _, _, init = _handshake(3)
    n, size = 200, 65536
    seen = {}

    class Spy(RecordSender):
        def _derive(self, seq):
            k, nn = super()._derive(seq)
            seen[seq] = (k, nn)
            return k, nn
    send = Spy(bytes(init.send._ck), 3, 1, b"c2s")
    t0 = time.perf_counter()
    for seq in range(n):
        send._derive(seq)
    t_kdf = time.perf_counter() - t0
    jobs = [(seen[q][0], seen[q][1], u8(1) + u64be(q), random_bytes(size)) for q in range(n)]
    _enc_batch(jobs)                                   # إحماء
    t_seq = min(_timed(lambda: _enc_batch(jobs)) for _ in range(3))
    chunks = [jobs[0::2], jobs[1::2]]
    res = {"records": n, "size": size, "kdf_s": t_kdf, "seq_s": t_seq}
    for w in (2, 4):
        with ThreadPoolExecutor(max_workers=w) as ex:
            list(ex.map(_enc_batch, [jobs[:4]]))
            t_thr = min(_timed(lambda: list(ex.map(_enc_batch, [jobs[i::w] for i in range(w)]))) for _ in range(3))
        res[f"thr{w}_s"] = t_thr
    total_mb = n * size / 1e6
    res.update({"seq_MBps": total_mb / t_seq, "thr2_MBps": total_mb / res["thr2_s"], "thr4_MBps": total_mb / res["thr4_s"],
                "speedup_thr2": t_seq / res["thr2_s"], "speedup_thr4": t_seq / res["thr4_s"], "kdf_us_per_key": t_kdf / n * 1e6})
    return res


def _timed(fn):
    t0 = time.perf_counter()
    fn()
    return time.perf_counter() - t0


def _memory():
    import gc, tracemalloc
    gc.collect()
    tracemalloc.start()
    base = tracemalloc.get_traced_memory()[0]
    sessions = [(RecordSender(random_bytes(32), 3, 1, b"c2s"), RecordReceiver(random_bytes(32), 3, 0, b"s2c"))
                for _ in range(10000)]
    per_session = (tracemalloc.get_traced_memory()[0] - base) / len(sessions)
    recv = RecordReceiver(random_bytes(32), 3, 0, b"s2c")
    base2 = tracemalloc.get_traced_memory()[0]
    for seq in range(MAX_SKIP):            # أسوأ حالة: أقصى عدد رسائل «متأخرة» مخزّنة
        recv.skipped[seq] = recv._derive(seq)
    skip_cache = tracemalloc.get_traced_memory()[0] - base2
    tracemalloc.stop()
    return {"per_session_bytes": per_session, "skip_cache_max_bytes": skip_cache, "max_skip": MAX_SKIP}


def _handshake_budget():
    sid = Identity.generate("mldsa65")
    acc = [0.0] * 5
    n_iter = 200
    for _ in range(n_iter):
        r, i = Responder(sid, 1), Initiator(sid.public_bytes(), 1, 1)
        t0 = time.perf_counter()
        sh = r.on_client_hello(i.client_hello); t1 = time.perf_counter()
        i.on_server_hello(sh); t2 = time.perf_counter()
        ck = i.client_kex(); t3 = time.perf_counter()
        fin = r.on_client_kex(ck); t4 = time.perf_counter()
        i.on_server_finished(fin); t5 = time.perf_counter()
        for idx, (a, b) in enumerate(((t0, t1), (t1, t2), (t2, t3), (t3, t4), (t4, t5))):
            acc[idx] += b - a
    steps = [a / n_iter * 1e6 for a in acc]
    return {"server_hello_us": steps[0], "client_verify_us": steps[1], "client_kex_us": steps[2],
            "server_finish_us": steps[3], "client_finish_us": steps[4],
            "server_total_us": steps[0] + steps[3], "client_total_us": steps[1] + steps[2] + steps[4],
            "bytes": {"ClientHello": len(i.client_hello), "ServerHello": len(sh), "ClientKex": len(ck),
                      "ServerFinished": len(fin)}}


def perf(json_path=None):
    print("\n=== 1) كلفة كل سجل حسب حجم الحمولة (Python + OpenSSL) ===")
    rec = _record_cost()
    for r in rec:
        print(f"  {r['suite']:<16} {r['size']:>6} B  seal {r['seal_us']:>7.2f} µs   open {r['open_us']:>7.2f} µs")
    print("=== 2) التوازي: اشتقاق تتابعي للمفاتيح ثم تشفير متوازٍ بخيوط مترابطة ===")
    par = _parallel()
    print(f"  اشتقاق كل مفتاح: {par['kdf_us_per_key']:.2f} µs | {par['records']} سجلاً × {par['size'] // 1024} KiB: "
          f"تسلسلي {par['seq_MBps']:.0f} MB/s | خيطان {par['thr2_MBps']:.0f} MB/s (×{par['speedup_thr2']:.2f}) | "
          f"4 خيوط على نواتين {par['thr4_MBps']:.0f} MB/s (×{par['speedup_thr4']:.2f})")
    print("=== 3) الذاكرة ===")
    mem = _memory()
    print(f"  جلسة (حالتا سجل): {mem['per_session_bytes']:.0f} B | مخزن الرسائل المتأخرة (أسوأ حالة، {mem['max_skip']} رسالة): "
          f"{mem['skip_cache_max_bytes'] / 1024:.1f} KiB")
    print("=== 4) ميزانية المصافحة (ميكروثانية) والبايتات ===")
    hb = _handshake_budget()
    for k in ("server_hello_us", "client_verify_us", "client_kex_us", "server_finish_us", "client_finish_us"):
        print(f"  {k:<20} {hb[k]:>8.1f}")
    print(f"  الخادم: {hb['server_total_us']:.0f} µs | العميل: {hb['client_total_us']:.0f} µs | بايتات: {hb['bytes']}")
    print("=== 5) Argon2id كموارد ===")
    salt = random_bytes(16)
    t, _ = _timeit(lambda: argon2id_key(b"password", salt), min_time=0.3, min_iter=2)
    conc = [1, 10, 100, 1000]
    print(f"  زمن التحقق الواحد: {t * 1e3:.1f} ms ⇒ {1 / t:.1f} تحقق/ث لكل نواة | ذاكرة: {ARGON2_MEMORY_KIB / 1024:.0f} MiB لكل تحقق")
    for c in conc:
        print(f"    {c:>5} تحقق متزامن ⇒ {c * ARGON2_MEMORY_KIB / 1024:.0f} MiB و {c / (1 / t):.1f} نواة")
    print("=== 6) كلفة النطاق لكل سجل: 9 B ترويسة + 16 B وسم = 25 B ===")
    for size in (16, 1024, 16384, 65536):
        print(f"  حمولة {size:>6} B ⇒ نسبة الزيادة {25 / size * 100:.2f}%")
    info = {"platform": platform.platform(), "cores": os.cpu_count(), "openssl": __import__("ssl").OPENSSL_VERSION,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "record_cost": rec, "parallel": par, "memory": mem, "handshake": hb,
            "argon2": {"op_s": t, "memory_kib": ARGON2_MEMORY_KIB, "time_cost": ARGON2_TIME_COST},
            "native": {"note": "openssl speed (C): see report table"}}
    if json_path:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(info, f, ensure_ascii=False, indent=2)
        print(f"\nتم حفظ النتائج في {json_path}")
    return info


def main(argv=None):
    ap = argparse.ArgumentParser(description="Hybrid PQ secure channel reference (educational).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    sub.add_parser("demo")
    b = sub.add_parser("bench")
    b.add_argument("--json", default=None)
    pf = sub.add_parser("perf")
    pf.add_argument("--json", default=None)
    args = ap.parse_args(argv)
    if args.cmd == "selftest":
        t = selftest()
        return 0 if t.failed == 0 else 1
    if args.cmd == "demo":
        demo()
        return 0
    if args.cmd == "perf":
        perf(args.json)
        return 0
    bench(args.json)
    return 0


if __name__ == "__main__":
    sys.exit(main())
