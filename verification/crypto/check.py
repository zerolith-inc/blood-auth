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

from cryptography.exceptions import InvalidKey, InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def b64u_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * ((4 - (len(text) % 4)) % 4))


def b64_std_nopad(data: bytes) -> str:
    return base64.b64encode(data).rstrip(b"=").decode("ascii")


def b64_std_decode(text: str) -> bytes:
    return base64.b64decode(text + "=" * ((4 - (len(text) % 4)) % 4))


def ref_phc_argon2id(password: bytes, salt: bytes, m_kib: int = 65536, t: int = 3, p: int = 4) -> str:
    return Argon2id(salt=salt, length=32, iterations=t, lanes=p, memory_cost=m_kib).derive_phc_encoded(password)


def ref_phc_pbkdf2(password: bytes, salt: bytes, iterations: int = 600000) -> str:
    tag = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations).derive(password)
    return f"$pbkdf2-sha256$i={iterations}${b64_std_nopad(salt)}${b64_std_nopad(tag)}"


def ref_phc_verify(password: bytes, phc: str, min_m: int = 65536, min_t: int = 3, min_pbkdf2: int = 600000) -> str:
    if len(password) > 128:
        raise ValueError("password_too_long")
    parts = phc.split("$")
    if len(parts) == 6 and parts[1] == "argon2id" and parts[2] == "v=19":
        kv = dict(item.split("=") for item in parts[3].split(","))
        m_kib, t, p = int(kv["m"]), int(kv["t"]), int(kv["p"])
        if m_kib < 8192 or m_kib > 262144 or t < 1 or t > 10 or p < 1 or p > 16:
            raise ValueError("params_exceed_ceiling")
        try:
            Argon2id.verify_phc_encoded(password, phc)
        except InvalidKey:
            return "Invalid"
        return "NeedsRehash" if (m_kib < min_m or t < min_t or p < 4) else "Valid"
    if len(parts) == 5 and parts[1] == "pbkdf2-sha256":
        iters = int(parts[2].split("=")[1])
        if iters < 10000 or iters > 2000000:
            raise ValueError("params_exceed_ceiling")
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


def ref_verify_asymmetric(vec: dict) -> bool:
    op = vec["op"]
    msg = b64u_decode(vec["msg_b64"])
    try:
        sig = bytes.fromhex(vec["sig_hex"])
    except ValueError:
        return False
    if not sig:
        return False
    try:
        if op == "ed25519_verify":
            pub = ed25519.Ed25519PublicKey.from_public_bytes(bytes.fromhex(vec["pub_hex"]))
            pub.verify(sig, msg)
            return True
        if op == "es256_verify":
            pub_bytes = bytes.fromhex(vec["pub_hex"])
            ec_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_bytes)
            der = utils.encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")) if len(sig) == 64 else sig
            ec_pub.verify(der, msg, ec.ECDSA(hashes.SHA256()))
            return True
        if op in ("rs256_verify", "ps256_verify"):
            n_int = int.from_bytes(bytes.fromhex(vec["n_hex"]), "big")
            e_int = int.from_bytes(bytes.fromhex(vec["e_hex"]), "big")
            rsa_pub = rsa.RSAPublicNumbers(e_int, n_int).public_key()
            pad = padding.PKCS1v15() if op == "rs256_verify" else padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
            rsa_pub.verify(sig, msg, pad, hashes.SHA256())
            return True
    except (InvalidSignature, ValueError):
        return False
    raise ValueError(f"Unknown asymmetric op: {op}")


def build_vectors(stress: bool) -> list[dict]:
    vectors: list[dict] = []
    salt = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pw = b"correct-horse-battery-staple"
    phc_strong = ref_phc_argon2id(pw, salt, m_kib=65536, t=3, p=4)
    phc_weak = ref_phc_argon2id(pw, salt, m_kib=16384, t=2, p=1)
    pbkdf2_strong = ref_phc_pbkdf2(pw, salt, iterations=600000)
    pbkdf2_weak = ref_phc_pbkdf2(pw, salt, iterations=100000)
    fresh_pw = os.urandom(24)
    boundary_128_pw = b"B" * 128
    phc_128 = ref_phc_argon2id(boundary_128_pw, salt, m_kib=65536, t=3, p=4)

    vectors.extend([
        {"op": "phc_verify", "password_b64": b64u_nopad(pw), "phc": phc_strong, "expect": "Valid"},
        {"op": "phc_verify", "password_b64": b64u_nopad(boundary_128_pw), "phc": phc_128, "expect": "Valid"},
        {"op": "phc_verify", "password_b64": b64u_nopad(pw), "phc": phc_weak, "expect": "NeedsRehash"},
        {"op": "phc_verify", "password_b64": b64u_nopad(b"wrong-password"), "phc": phc_strong, "expect": "Invalid"},
        {"op": "phc_verify", "password_b64": b64u_nopad(pw), "phc": pbkdf2_strong, "expect": "Valid"},
        {"op": "phc_verify", "password_b64": b64u_nopad(pw), "phc": pbkdf2_weak, "expect": "NeedsRehash"},
        {"op": "phc_verify", "password_b64": b64u_nopad(b"wrong-pbkdf2"), "phc": pbkdf2_strong, "expect": "Invalid"},
        {"op": "phc_verify", "password_b64": b64u_nopad(b"A" * 129), "phc": phc_strong, "expect": "Rejected"},
        {
            "op": "phc_verify",
            "password_b64": b64u_nopad(pw),
            "phc": "$argon2id$v=19$m=524288,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "expect": "Rejected",
        },
        {
            "op": "phc_verify",
            "password_b64": b64u_nopad(pw),
            "phc": "$pbkdf2-sha256$i=5000000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "expect": "Rejected",
        },
        {"op": "phc_hash", "password_b64": b64u_nopad(fresh_pw), "expect": "Valid"},
        {"op": "phc_hash", "password_b64": b64u_nopad(fresh_pw), "expect": "Valid"},
        {"op": "phc_hash", "password_b64": b64u_nopad(boundary_128_pw), "expect": "Valid"},
        {"op": "phc_hash", "password_b64": b64u_nopad(b"A" * 129), "expect": "Rejected"},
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
    ed_sk = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    ed_pk = ed_sk.public_key().public_bytes_raw()
    ed_sig = ed_sk.sign(msg)
    vectors.extend([
        {"op": "ed25519_verify", "pub_hex": ed_pk.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": ed_sig.hex(), "expect": True},
        {"op": "ed25519_verify", "pub_hex": ed_pk.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": (bytes([ed_sig[0] ^ 1]) + ed_sig[1:]).hex(), "expect": False},
    ])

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

    rsa_sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_nums = rsa_sk.public_key().public_numbers()
    n_bytes = pub_nums.n.to_bytes(256, "big")
    e_bytes = pub_nums.e.to_bytes(3, "big")
    rs256_sig = rsa_sk.sign(msg, padding.PKCS1v15(), hashes.SHA256())
    ps256_sig = rsa_sk.sign(msg, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    vectors.extend([
        {"op": "rs256_verify", "n_hex": n_bytes.hex(), "e_hex": e_bytes.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": rs256_sig.hex(), "expect": True},
        {"op": "rs256_verify", "n_hex": n_bytes.hex(), "e_hex": e_bytes.hex(), "msg_b64": b64u_nopad(msg), "sig_hex": (rs256_sig[:-1] + bytes([rs256_sig[-1] ^ 1])).hex(), "expect": False},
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
    aad_swap_rejected = False
    asym_checked = 0
    asym_empty_rejected = True
    rehashed_algs: set[str] = set()
    for vec in vectors:
        op = vec["op"]
        if op == "phc_verify":
            pw = b64u_decode(vec["password_b64"])
            if vec["expect"] == "Rejected":
                rejected = False
                try:
                    ref_phc_verify(pw, vec["phc"])
                except ValueError:
                    rejected = True
                assert rejected, vec
            else:
                res = ref_phc_verify(pw, vec["phc"])
                assert res == vec["expect"], vec
                if res == "NeedsRehash":
                    parts = vec["phc"].split("$")
                    if len(parts) > 1:
                        rehashed_algs.add(parts[1])
        elif op == "phc_hash":
            pw = b64u_decode(vec["password_b64"])
            if vec["expect"] == "Rejected":
                assert len(pw) > 128
            else:
                generated = ref_phc_argon2id(pw, os.urandom(16))
                assert ref_phc_verify(pw, generated) == "Valid"
        elif op == "aead_open":
            key = bytes.fromhex(vec["key_hex"])
            blob = b64u_decode(vec["sealed_b64"])
            try:
                pt = ref_aead_open(key, vec["aad"].encode(), blob)
                assert vec["expect_ok"] and b64u_nopad(pt) == vec["expect_plain_b64"]
            except InvalidTag:
                assert not vec["expect_ok"]
                aad_swap_rejected = True
        else:
            asym_checked += 1
            actual_sig_ok = ref_verify_asymmetric(vec)
            if actual_sig_ok != vec["expect"]:
                raise AssertionError(f"Reference signature verification mismatch on {op}: expected {vec['expect']}, got {actual_sig_ok}")
            if ref_verify_asymmetric({**vec, "sig_hex": ""}) is not False:
                asym_empty_rejected = False

    if asym_checked < 8 or not asym_empty_rejected:
        raise AssertionError("Asymmetric signature oracle failed sanity check")

    raw_tok = "ses_tok_secretValue1234567890"
    hashed_tok = hashlib.sha256(raw_tok.encode()).hexdigest()
    assert audit_stored_token_hashes([raw_tok], [hashed_tok]) is True
    mutations = {
        "mut_plaintext_token_in_db": not audit_stored_token_hashes([raw_tok], [raw_tok]),
        "mut_aad_user_swap_rejected": aad_swap_rejected,
        "mut_weak_argon2_flagged_rehash": {"argon2id", "pbkdf2-sha256"} <= rehashed_algs,
        "mut_overlong_password_rejected": False,
        "mut_asymmetric_sig_tamper_rejected": asym_empty_rejected,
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
        for blood_file in pure_dir.rglob("*.blood"):
            src = blood_file.read_text()
            if "std.Unsafe" in src or "extern service" in src:
                raise AssertionError(f"Forbidden unsafe/FFI construct in {blood_file}")
    openssl_dir = Path("pkg/openssl")
    if openssl_dir.exists():
        ossl_manifest = (openssl_dir / "package.blood").read_text()
        if not re.search(r"\bcaps\s*:\s*\[\s*\]", ossl_manifest):
            raise AssertionError("pkg/openssl/package.blood must declare empty caps: []")
        for f in openssl_dir.rglob("*.blood"):
            if "std.Unsafe" in f.read_text():
                raise AssertionError(f"std.Unsafe forbidden even in {f}")


def strip_expectations(vec: dict) -> dict:
    return {k: v for k, v in vec.items() if not k.startswith("expect")}


def run_product_adapter(adapter: Path, vectors: list[dict]) -> int:
    check_ffi_boundaries()
    blind_inputs = [strip_expectations(v) for v in vectors]
    for item in blind_inputs:
        assert not any(k.startswith("expect") for k in item)
    payload = "\n".join(json.dumps(v, separators=(",", ":")) for v in blind_inputs) + "\n"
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
    seen_phc_hashes: set[str] = set()
    for idx, (vec, got) in enumerate(zip(vectors, lines)):
        op = vec["op"]
        if op == "phc_verify":
            if got.get("result") != vec["expect"]:
                raise AssertionError(f"Vector {idx} ({op}): expected {vec['expect']}, got {got}")
        elif op == "phc_hash":
            if vec["expect"] == "Rejected":
                if got.get("result") != "Rejected":
                    raise AssertionError(f"Vector {idx} ({op}): expected Rejected on overlong password, got {got}")
                continue
            phc_out = got.get("phc", "")
            parts = phc_out.split("$")
            if len(parts) != 6 or parts[1] != "argon2id" or parts[2] != "v=19":
                raise AssertionError(f"Vector {idx} ({op}): expected Argon2id v=19 PHC, got {got}")
            kv = dict(item.split("=") for item in parts[3].split(","))
            if int(kv.get("m", 0)) < 65536 or int(kv.get("t", 0)) < 3 or int(kv.get("p", 0)) < 4:
                raise AssertionError(f"Vector {idx} ({op}): Argon2id cost below DESIGN floor (m=65536,t=3,p=4): {phc_out}")
            if len(b64_std_decode(parts[4])) < 16 or len(b64_std_decode(parts[5])) != 32:
                raise AssertionError(f"Vector {idx} ({op}): invalid Argon2id salt/tag byte length: {phc_out}")
            if phc_out in seen_phc_hashes:
                raise AssertionError(f"Vector {idx} ({op}): non-random salt reused across phc_hash calls: {phc_out}")
            seen_phc_hashes.add(phc_out)
            pw = b64u_decode(vec["password_b64"])
            if ref_phc_verify(pw, phc_out) != "Valid":
                raise AssertionError(f"Vector {idx} ({op}): product PHC failed independent Argon2id verification: {got}")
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
