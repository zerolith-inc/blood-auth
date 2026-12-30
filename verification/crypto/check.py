#!/usr/bin/env python3
"""V1 Crypto & Secrets verifier: PHC Argon2id/PBKDF2, AES-256-GCM AAD, asymmetric sigs, and FFI isolation."""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def b64u_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64_std_nopad(data: bytes) -> str:
    return base64.b64encode(data).rstrip(b"=").decode("ascii")


def b64_std_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.b64decode(text + pad)


def ref_phc_argon2id(password: bytes, salt: bytes, m_kib: int = 65536, t: int = 3, p: int = 4) -> str:
    kdf = Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m_kib)
    tag = kdf.derive(password)
    return f"$argon2id$v=19$m={m_kib},t={t},p={p}${b64_std_nopad(salt)}${b64_std_nopad(tag)}"


def ref_phc_verify(password: bytes, phc: str, min_m: int = 65536, min_t: int = 3, min_pbkdf2: int = 600000) -> str:
    if len(password) > 128:
        raise ValueError("password_too_long")
    parts = phc.split("$")
    if len(parts) == 6 and parts[1] == "argon2id" and parts[2] == "v=19":
        kv = dict(item.split("=") for item in parts[3].split(","))
        m_kib, t, p = int(kv["m"]), int(kv["t"]), int(kv["p"])
        if m_kib > 262144 or t > 10 or p > 16:
            raise ValueError("params_exceed_ceiling")
        salt = b64_std_decode(parts[4])
        expected = b64_std_decode(parts[5])
        actual = Argon2id(salt=salt, length=len(expected), iterations=t, lanes=p, memory_cost=m_kib).derive(password)
        if not hmac.compare_digest(actual, expected):
            return "Invalid"
        return "NeedsRehash" if (m_kib < min_m or t < min_t) else "Valid"
    if len(parts) == 5 and parts[1] == "pbkdf2-sha256":
        iters = int(parts[2].split("=")[1])
        salt = b64_std_decode(parts[3])
        expected = b64_std_decode(parts[4])
        actual = PBKDF2HMAC(algorithm=hashes.SHA256(), length=len(expected), salt=salt, iterations=iters).derive(password)
        if not hmac.compare_digest(actual, expected):
            return "Invalid"
        return "NeedsRehash" if iters < min_pbkdf2 else "Valid"
    raise ValueError("unsupported_phc")


def ref_aead_seal(key: bytes, nonce: bytes, aad: bytes, plain: bytes) -> bytes:
    return nonce + AESGCM(key).encrypt(nonce, plain, aad)


def ref_aead_open(key: bytes, aad: bytes, blob: bytes) -> bytes:
    if len(blob) < 28:
        raise InvalidTag()
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def build_vectors(stress: bool) -> list[dict]:
    vectors: list[dict] = []
    salt = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pw = b"correct-horse-battery-staple"
    phc_strong = ref_phc_argon2id(pw, salt, m_kib=65536, t=3, p=4)
    phc_weak = ref_phc_argon2id(pw, salt, m_kib=16384, t=2, p=1)
    vectors.extend([
        {"op": "phc_verify", "password_b64": b64u_nopad(pw), "phc": phc_strong, "expect": "Valid"},
        {"op": "phc_verify", "password_b64": b64u_nopad(pw), "phc": phc_weak, "expect": "NeedsRehash"},
        {"op": "phc_verify", "password_b64": b64u_nopad(b"wrong-password"), "phc": phc_strong, "expect": "Invalid"},
    ])

    key = hashlib.sha256(b"blood-auth-master-secret-epoch-1").digest()
    nonce = bytes.fromhex("a1a2a3a4a5a6a7a8a9aaabac")
    aad_good = b"blood-auth.totp.v1|usr_01"
    aad_swapped = b"blood-auth.totp.v1|usr_02"
    sealed = ref_aead_seal(key, nonce, aad_good, b"JBSWY3DPEHPK3PXP")
    vectors.extend([
        {
            "op": "aead_open",
            "key_hex": key.hex(),
            "aad": aad_good.decode(),
            "sealed_b64": b64u_nopad(sealed),
            "expect_ok": True,
            "expect_plain_b64": b64u_nopad(b"JBSWY3DPEHPK3PXP"),
        },
        {
            "op": "aead_open",
            "key_hex": key.hex(),
            "aad": aad_swapped.decode(),
            "sealed_b64": b64u_nopad(sealed),
            "expect_ok": False,
        },
    ])

    msg = b"authenticatorData||sha256(clientDataJSON)"
    # Ed25519
    ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    ed_pk = ed_sk.public_key().public_bytes_raw()
    ed_sig = ed_sk.sign(msg)
    vectors.extend([
        {"op": "ed25519_verify", "pub_hex": ed_pk.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": ed_sig.hex(), "expect": True},
        {"op": "ed25519_verify", "pub_hex": ed_pk.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": (bytes([ed_sig[0] ^ 1]) + ed_sig[1:]).hex(), "expect": False},
    ])

    # ES256 (NIST P-256, both DER and raw P1363 R||S 64-byte signatures)
    ec_sk = ec.derive_private_key(0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF, ec.SECP256R1())
    nums = ec_sk.public_key().public_numbers()
    sec1_uncompressed = b"\x04" + nums.x.to_bytes(32, "big") + nums.y.to_bytes(32, "big")
    der_sig = ec_sk.sign(msg, ec.ECDSA(hashes.SHA256()))
    r_int, s_int = utils.decode_dss_signature(der_sig)
    p1363_sig = r_int.to_bytes(32, "big") + s_int.to_bytes(32, "big")
    vectors.extend([
        {"op": "es256_verify", "pub_hex": sec1_uncompressed.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": der_sig.hex(), "expect": True},
        {"op": "es256_verify", "pub_hex": sec1_uncompressed.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": p1363_sig.hex(), "expect": True},
        {"op": "es256_verify", "pub_hex": sec1_uncompressed.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": (bytes([p1363_sig[0] ^ 0x80]) + p1363_sig[1:]).hex(), "expect": False},
    ])

    # RS256 and PS256 (2048-bit RSA)
    rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = rsa_sk.public_key().public_numbers()
    n_bytes = pub_nums.n.to_bytes(256, "big")
    e_bytes = pub_nums.e.to_bytes(3, "big")
    rs256_sig = rsa_sk.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    ps256_sig = rsa_sk.sign(msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    vectors.extend([
        {"op": "rs256_verify", "n_hex": n_bytes.hex(), "e_hex": e_bytes.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": rs256_sig.hex(), "expect": True},
        {"op": "rs256_verify", "n_hex": n_bytes.hex(), "e_hex": e_bytes.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": (bytes([rs256_sig[10] ^ 1]) + rs256_sig[11:] if False else rs256_sig[:-1] + bytes([rs256_sig[-1] ^ 1])).hex(), "expect": False},
        {"op": "ps256_verify", "n_hex": n_bytes.hex(), "e_hex": e_bytes.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": ps256_sig.hex(), "expect": True},
        {"op": "ps256_verify", "n_hex": n_bytes.hex(), "e_hex": e_bytes.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": (ps256_sig[:-1] + bytes([ps256_sig[-1] ^ 1])).hex(), "expect": False},
    ])

    if stress:
        for i in range(16):
            extra_msg = os.urandom(64 + i)
            s_der = ec_sk.sign(extra_msg, ec.ECDSA(hashes.SHA256()))
            vectors.append({"op": "es256_verify", "pub_hex": sec1_uncompressed.hex(), "msg_b64": b64u_nopad(extra_msg), "sig_hex": s_der.hex(), "expect": True})
    return vectors


def audit_stored_token_hashes(raw_tokens: list[str], db_values: list[str]) -> bool:
    hex64 = re.compile(r"^[0-9a-f]{64}$")
    raw_set = set(raw_tokens)
    for val in db_values:
        if val in raw_set or any(tok in val for tok in raw_set) or not hex64.match(val):
            return False
    return True


def verify_reference_and_mutations(vectors: list[dict]) -> dict[str, str]:
    # 1. Verify positive & negative vectors on independent reference oracle.
    for vec in vectors:
        op = vec["op"]
        if op == "phc_verify":
            pw = base64.urlsafe_b64decode(vec["password_b64"] + "===")
            assert ref_phc_verify(pw, vec["phc"]) == vec["expect"], vec
        elif op == "aead_open":
            key = bytes.fromhex(vec["key_hex"])
            blob = base64.urlsafe_b64decode(vec["sealed_b64"] + "===")
            try:
                pt = ref_aead_open(key, vec["aad"].encode(), blob)
                assert vec["expect_ok"] and b64u_nopad(pt) == vec["expect_plain_b64"]
            except InvalidTag:
                assert not vec["expect_ok"]

    # 2. Verify every negative mutation control is caught.
    raw_tok = "ses_tok_secretValue1234567890"
    hashed_tok = hashlib.sha256(raw_tok.encode()).hexdigest()
    assert audit_stored_token_hashes([raw_tok], [hashed_tok]) is True
    mutations = {
        "mut_plaintext_token_in_db": not audit_stored_token_hashes([raw_tok], [raw_tok]),
        "mut_aad_user_swap_rejected": not vectors[4]["expect_ok"],
        "mut_weak_argon2_flagged_rehash": vectors[1]["expect"] == "NeedsRehash",
        "mut_overlong_password_rejected": False,
    }
    try:
        ref_phc_verify(b"A" * 129, vectors[0]["phc"])
    except ValueError:
        mutations["mut_overlong_password_rejected"] = True

    failed_muts = [k for k, caught in mutations.items() if not caught]
    if failed_muts:
        raise AssertionError(f"Uncaught crypto mutations: {failed_muts}")
    return {k: "caught" for k in mutations}


def check_ffi_boundaries() -> None:
    for pure_dir in (Path("pkg/auth"), Path("pkg/plugins")):
        if not pure_dir.exists():
            continue
        manifest = pure_dir / "package.blood"
        if not manifest.is_file():
            raise AssertionError(f"Missing {manifest}")
        text = manifest.read_text()
        if "allow_ffi" in text or "ffi:" in text or "Ffi" in text:
            raise AssertionError(f"FFI forbidden in {manifest}")
        if "caps: []" not in text:
            raise AssertionError(f"{manifest} must declare caps: []")
        for blood_file in pure_dir.rglob("*.blood"):
            src = blood_file.read_text()
            if "std.Unsafe" in src or "extern service" in src:
                raise AssertionError(f"Forbidden unsafe/FFI construct in {blood_file}")
    if Path("pkg/openssl").exists():
        for f in Path("pkg/openssl").rglob("*.blood"):
            if "std.Unsafe" in f.read_text():
                raise AssertionError(f"std.Unsafe forbidden even in {f}")


def run_product_adapter(adapter: Path, vectors: list[dict]) -> int:
    check_ffi_boundaries()
    payload = "\n".join(json.dumps(v, separators=(",", ":")) for v in vectors) + "\n"
    proc = subprocess.run(
        [str(adapter), "crypto-probe"],
        input=payload,
        text=True,
        capture_output=True,
        timeout=60,
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    if len(lines) != len(vectors):
        raise AssertionError(f"crypto-probe count mismatch: got {len(lines)}, expected {len(vectors)}")
    for idx, (vec, got) in enumerate(zip(vectors, lines)):
        op = vec["op"]
        if op == "phc_verify":
            if got.get("result") != vec["expect"]:
                raise AssertionError(f"Vector {idx} ({op}): expected {vec['expect']}, got {got}")
        elif op == "aead_open":
            if bool(got.get("ok")) != vec["expect_ok"]:
                raise AssertionError(f"Vector {idx} ({op}): expected ok={vec['expect_ok']}, got {got}")
            if vec["expect_ok"] and got.get("plain_b64") != vec["expect_plain_b64"]:
                raise AssertionError(f"Vector {idx} ({op}) plaintext mismatch: {got}")
        else:
            if bool(got.get("valid")) != vec["expect"]:
                raise AssertionError(f"Vector {idx} ({op}): expected {vec['expect']}, got {got}")
    return len(vectors)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--adapter", type=Path)
    ap.add_argument("--stress", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("target/evidence/crypto.json"))
    args = ap.parse_args()

    vectors = build_vectors(args.stress)
    mutations = verify_reference_and_mutations(vectors)
    product_checked = 0
    if args.adapter:
        product_checked = run_product_adapter(args.adapter, vectors)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps({
        "suite": "crypto",
        "oracle_vectors": len(vectors),
        "mutations": mutations,
        "product_vectors_verified": product_checked,
        "product_status": "verified" if args.adapter else "unassessed",
    }, indent=2) + "\n")
    print(f"V1 crypto: {len(vectors)} oracle vectors, {len(mutations)} mutations caught, product={product_checked}")


if __name__ == "__main__":
    main()
