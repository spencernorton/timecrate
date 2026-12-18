#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright 2026 Spencer Norton
"""Timecrate post-quantum authenticated envelope helper (TIMECRATE-PQ3 + legacy PQ2).

Provides crypto-agile, streaming post-quantum encryption and signing using only
standard system libraries (OpenSSL 3.5+ CLI and libcrypto.so.3 via ctypes, plus
optional Classic McEliece via python3-mceliece or the mceliece CLI tools).

Wire format — TIMECRATE-PQ3 (full PQE, zero GPG, mandatory SLH-DSA signature):
  Line 1 (ASCII JSON, <= 64 KiB, terminated by LF):
    TIMECRATE-PQ3 {"aead":"AES-256-GCM","chunk":1048576,"kems":[...],"payload":"tar.zst","salt":"...","sig":{"alg":"SLH-DSA-SHA2-256f","fpr":"..."},"v":3}
  Body (STREAM-style chunked AES-256-GCM):
    Repeated records until flags == 1:
      uint8 flags (0 = data, 1 = final)
      uint32_be chunk_len
      bytes[chunk_len] ciphertext
      bytes[16] gcm_tag
    Key/nonce derived via HKDF-SHA512 over algorithm- and length-framed KEM
    shared secrets and SHA-512(line1_without_lf). Every chunk binds
    (header_hash, chunk_index, flags, chunk_len) as AAD and
    (nonce_prefix || chunk_index) as 96-bit nonce.
  Mandatory trailing signature:
    8 bytes magic: b"TCSIG3\\x00\\x00"
    uint32_be sig_len
    bytes[sig_len] signature over b"TIMECRATE-PQ3-SIG\\x00" + SHA-512(line1 + LF + body)

Legacy wire format — TIMECRATE-PQ2 (v3.3–3.4 hybrid GPG-inside-PQ):
  Line 1 starts with "TIMECRATE-PQ2 ", v == 2, payload implicitly "gpg",
  unframed concatenated KEM secrets, optional TCSIG2\\x00\\x00 trailer.
  100% readable automatically alongside TIMECRATE-PQ3.
"""

import argparse
import base64
import ctypes
import ctypes.util
import hashlib
import hmac
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

PQ1_PREFIX = b"TIMECRATE-PQ1 "
PQ2_PREFIX = b"TIMECRATE-PQ2 "
PQ3_PREFIX = b"TIMECRATE-PQ3 "
SIG_MAGIC_V2 = b"TCSIG2\x00\x00"
SIG_MAGIC_V3 = b"TCSIG3\x00\x00"
MAX_HEADER_BYTES = 65536
MIN_CHUNK = 4096
MAX_CHUNK = 16 * 1024 * 1024
DEFAULT_CHUNK = 1024 * 1024

ML_KEM_ALGS = ("ML-KEM-1024", "ML-KEM-768", "ML-KEM-512")
SLH_DSA_ALGS = (
    "SLH-DSA-SHA2-256f",
    "SLH-DSA-SHA2-256s",
    "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-192s",
    "SLH-DSA-SHA2-128f",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHAKE-256f",
    "SLH-DSA-SHAKE-128f",
)
MCELIECE_PARAMS = {
    "Classic-McEliece-6960119": ("mceliece6960119", "mceliece6960119f", 1047319, 13948, 194, 32),
    "Classic-McEliece-8192128": ("mceliece8192128", "mceliece8192128f", 1357824, 14120, 208, 32),
    "Classic-McEliece-6688128": ("mceliece6688128", "mceliece6688128f", 1044992, 13932, 208, 32),
    "Classic-McEliece-348864": ("mceliece348864", "mceliece348864f", 261120, 6492, 96, 32),
}


class EnvelopeError(Exception):
    pass


def _wipe_file(path: str) -> None:
    """Overwrite a temporary secret file with zeros before unlinking (defense-in-depth)."""
    try:
        st = os.stat(path)
        if st.st_size > 0:
            with open(path, "r+b") as fh:
                fh.write(b"\x00" * st.st_size)
                fh.flush()
    except OSError:
        pass
    try:
        os.unlink(path)
    except OSError:
        pass


def _touch_0600(path: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.close(fd)


# ---- libcrypto AES-256-GCM (zero external Python dependencies) ---------------

_LIBCRYPTO = None
EVP_CTRL_GCM_SET_IVLEN = 0x9
EVP_CTRL_GCM_GET_TAG = 0x10
EVP_CTRL_GCM_SET_TAG = 0x11


def _load_libcrypto():
    global _LIBCRYPTO
    if _LIBCRYPTO is not None:
        return _LIBCRYPTO
    candidates = [
        ctypes.util.find_library("crypto"),
        "libcrypto.so.3",
        "libcrypto.so",
    ]
    lib = None
    for name in candidates:
        if not name:
            continue
        try:
            lib = ctypes.CDLL(name)
            break
        except OSError:
            continue
    if lib is None:
        raise EnvelopeError("OpenSSL libcrypto shared library not found")

    lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
    lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
    lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
    lib.EVP_EncryptInit_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
    ]
    lib.EVP_EncryptInit_ex.restype = ctypes.c_int
    lib.EVP_EncryptUpdate.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
    ]
    lib.EVP_EncryptUpdate.restype = ctypes.c_int
    lib.EVP_EncryptFinal_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)
    ]
    lib.EVP_EncryptFinal_ex.restype = ctypes.c_int
    lib.EVP_DecryptInit_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
    ]
    lib.EVP_DecryptInit_ex.restype = ctypes.c_int
    lib.EVP_DecryptUpdate.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
    ]
    lib.EVP_DecryptUpdate.restype = ctypes.c_int
    lib.EVP_DecryptFinal_ex.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)
    ]
    lib.EVP_DecryptFinal_ex.restype = ctypes.c_int
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p
    ]
    lib.EVP_CIPHER_CTX_ctrl.restype = ctypes.c_int

    _LIBCRYPTO = lib
    return lib


def gcm_encrypt(key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    lib = _load_libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise EnvelopeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise EnvelopeError("EVP_EncryptInit_ex(cipher) failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1:
            raise EnvelopeError("EVP_CTRL_GCM_SET_IVLEN failed")
        if lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise EnvelopeError("EVP_EncryptInit_ex(key/iv) failed")
        outl = ctypes.c_int(0)
        if aad and lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) != 1:
            raise EnvelopeError("EVP_EncryptUpdate(aad) failed")
        out = ctypes.create_string_buffer(len(plaintext) + 16)
        n = 0
        if plaintext:
            if lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl), plaintext, len(plaintext)) != 1:
                raise EnvelopeError("EVP_EncryptUpdate(data) failed")
            n = outl.value
        fl = ctypes.c_int(0)
        if lib.EVP_EncryptFinal_ex(ctx, ctypes.byref(out, n), ctypes.byref(fl)) != 1:
            raise EnvelopeError("EVP_EncryptFinal_ex failed")
        tag = ctypes.create_string_buffer(16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1:
            raise EnvelopeError("EVP_CTRL_GCM_GET_TAG failed")
        return out.raw[: n + fl.value], tag.raw
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def gcm_decrypt(key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    if len(tag) != 16:
        raise EnvelopeError("invalid GCM tag length")
    lib = _load_libcrypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise EnvelopeError("EVP_CIPHER_CTX_new failed")
    try:
        if lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1:
            raise EnvelopeError("EVP_DecryptInit_ex(cipher) failed")
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1:
            raise EnvelopeError("EVP_CTRL_GCM_SET_IVLEN failed")
        if lib.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1:
            raise EnvelopeError("EVP_DecryptInit_ex(key/iv) failed")
        outl = ctypes.c_int(0)
        if aad and lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) != 1:
            raise EnvelopeError("EVP_DecryptUpdate(aad) failed")
        out = ctypes.create_string_buffer(len(ciphertext) + 16)
        n = 0
        if ciphertext:
            if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outl), ciphertext, len(ciphertext)) != 1:
                raise EnvelopeError("EVP_DecryptUpdate(data) failed")
            n = outl.value
        tag_buf = ctypes.create_string_buffer(tag, 16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_buf) != 1:
            raise EnvelopeError("EVP_CTRL_GCM_SET_TAG failed")
        fl = ctypes.c_int(0)
        if lib.EVP_DecryptFinal_ex(ctx, ctypes.byref(out, n), ctypes.byref(fl)) != 1:
            raise EnvelopeError("AEAD authentication failed (wrong secret key or tampered kit)")
        return out.raw[: n + fl.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha512).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def derive_stream_keys(version: int, kem_secrets: list[tuple[str, bytes]], salt: bytes, header_hash: bytes) -> tuple[bytes, bytes]:
    if version == 3:
        parts = []
        for alg, ss in kem_secrets:
            alg_b = alg.encode("ascii")
            parts.append(struct.pack(">H", len(alg_b)) + alg_b + struct.pack(">H", len(ss)) + ss)
        ikm = b"".join(parts)
        key = hkdf_sha512(ikm, salt, b"TIMECRATE-PQ3-KEY\x00" + header_hash, 32)
        nonce_prefix = hkdf_sha512(ikm, salt, b"TIMECRATE-PQ3-NONCE\x00" + header_hash, 4)
        return key, nonce_prefix
    if version == 2:
        ikm = b"".join(ss for _alg, ss in kem_secrets)
        key = hkdf_sha512(ikm, salt, b"TIMECRATE-PQ2-KEY\x00" + header_hash, 32)
        nonce_prefix = hkdf_sha512(ikm, salt, b"TIMECRATE-PQ2-NONCE\x00" + header_hash, 4)
        return key, nonce_prefix
    raise EnvelopeError(f"unsupported envelope version for key derivation: {version}")


# ---- OpenSSL & Classic McEliece capability / key helpers ---------------------

def _run(cmd: list[str], inp: bytes | None = None, check: bool = True) -> subprocess.CompletedProcess:
    try:
        res = subprocess.run(cmd, input=inp, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except FileNotFoundError as exc:
        raise EnvelopeError(f"required tool not found: {cmd[0]}") from exc
    if check and res.returncode != 0:
        err = res.stderr.decode("utf-8", errors="replace").strip().splitlines()
        detail = err[-1] if err else f"exit {res.returncode}"
        raise EnvelopeError(f"{cmd[0]} failed: {detail}")
    return res


def openssl_has_kem(alg: str = "ML-KEM-1024") -> bool:
    if not shutil.which("openssl"):
        return False
    res = _run(["openssl", "list", "-kem-algorithms"], check=False)
    return res.returncode == 0 and alg.encode() in res.stdout


def openssl_has_sig(alg: str = "SLH-DSA-SHA2-256f") -> bool:
    if not shutil.which("openssl"):
        return False
    res = _run(["openssl", "list", "-signature-algorithms"], check=False)
    return res.returncode == 0 and alg.encode() in res.stdout


def mceliece_backend(alg: str = "Classic-McEliece-6960119") -> str:
    if alg not in MCELIECE_PARAMS:
        return ""
    base, fast, *_ = MCELIECE_PARAMS[alg]
    try:
        import mceliece as _mc  # type: ignore
        if hasattr(_mc, fast) or hasattr(_mc, base):
            return "python"
    except Exception:
        pass
    if shutil.which(f"{base}-enc") and shutil.which(f"{base}-dec") and (
        shutil.which(f"{fast}-keypair") or shutil.which(f"{base}-keypair")
    ):
        return "cli"
    return ""


def openssl_pub_der(pub_path: str | None = None, sec_path: str | None = None) -> bytes:
    if pub_path and os.path.isfile(pub_path):
        return _run(["openssl", "pkey", "-pubin", "-in", pub_path, "-outform", "DER"]).stdout
    if sec_path and os.path.isfile(sec_path):
        return _run(["openssl", "pkey", "-in", sec_path, "-pubout", "-outform", "DER"]).stdout
    raise EnvelopeError("no OpenSSL public or secret key file available")


def openssl_fpr(pub_path: str | None = None, sec_path: str | None = None) -> str:
    return hashlib.sha256(openssl_pub_der(pub_path, sec_path)).hexdigest()


def _detect_openssl_alg(path: str, allowed: tuple[str, ...], is_pub: bool, label: str) -> str:
    cmd = ["openssl", "pkey"] + (["-pubin"] if is_pub else []) + ["-in", path, "-text", "-noout"]
    txt = _run(cmd).stdout.decode("utf-8", "replace")
    # Inspect the header line first so arbitrary text cannot spoof an algorithm name.
    first_line = txt.splitlines()[0] if txt.splitlines() else ""
    alg = next((a for a in allowed if a in first_line), "")
    if not alg:
        alg = next((a for a in allowed if a in txt), "")
    if not alg:
        raise EnvelopeError(f"key file '{os.path.basename(path)}' is not a supported {label} key")
    return alg


def armor_mceliece(kind: str, alg: str, raw: bytes, meta: dict[str, str] | None = None) -> bytes:
    tag = f"TIMECRATE {alg.upper()} {kind.upper()}"
    lines = [f"-----BEGIN {tag}-----"]
    for k, v in sorted((meta or {}).items()):
        lines.append(f"{k}: {v}")
    if meta:
        lines.append("")
    b64 = base64.b64encode(raw).decode("ascii")
    for i in range(0, len(b64), 76):
        lines.append(b64[i : i + 76])
    lines.append(f"-----END {tag}-----")
    return ("\n".join(lines) + "\n").encode("ascii")


def unarmor_mceliece(data: bytes, expect_kind: str) -> tuple[str, bytes, dict[str, str]]:
    text = data.decode("ascii", errors="strict").splitlines()
    if len(text) < 3:
        raise EnvelopeError("invalid Classic McEliece armored key")
    begin = text[0].strip()
    end = text[-1].strip()
    if not begin.startswith("-----BEGIN TIMECRATE ") or not begin.endswith("-----"):
        raise EnvelopeError("invalid Classic McEliece key header")
    inner = begin[len("-----BEGIN TIMECRATE ") : -len("-----")]
    parts = inner.rsplit(" ", 2)
    if len(parts) != 3 or f"{parts[1]} {parts[2]}" != expect_kind.upper():
        raise EnvelopeError(f"expected Classic McEliece {expect_kind}, got '{inner}'")
    alg_upper = parts[0]
    alg = next((k for k in MCELIECE_PARAMS if k.upper() == alg_upper), "")
    if not alg:
        raise EnvelopeError(f"unsupported Classic McEliece parameter set: {alg_upper}")
    if end != f"-----END TIMECRATE {inner}-----":
        raise EnvelopeError("mismatched Classic McEliece footer")
    meta: dict[str, str] = {}
    body_start = 1
    while body_start < len(text) - 1:
        line = text[body_start].strip()
        if not line:
            body_start += 1
            break
        if ":" in line and not line.endswith("="):
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip()
            body_start += 1
        else:
            break
    raw = base64.b64decode("".join(text[body_start:-1]), validate=True)
    return alg, raw, meta


def mceliece_keygen(alg: str) -> tuple[bytes, bytes]:
    if alg not in MCELIECE_PARAMS:
        raise EnvelopeError(f"unsupported Classic McEliece algorithm: {alg}")
    base, fast, pk_len, sk_len, _, _ = MCELIECE_PARAMS[alg]
    backend = mceliece_backend(alg)
    if backend == "python":
        import mceliece as _mc  # type: ignore
        mod = getattr(_mc, fast, None) or getattr(_mc, base)
        pk, sk = mod.keypair()
    elif backend == "cli":
        exe = shutil.which(f"{fast}-keypair") or shutil.which(f"{base}-keypair")
        assert exe is not None
        with tempfile.TemporaryDirectory() as td:
            pkp = os.path.join(td, "pk")
            skp = os.path.join(td, "sk")
            fd_pk = os.open(pkp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            fd_sk = os.open(skp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                def _dup():
                    a, b = fd_pk, fd_sk
                    if b == 5:
                        b = os.dup(b)
                    os.dup2(a, 5)
                    os.dup2(b, 9)
                res = subprocess.run([exe], preexec_fn=_dup, close_fds=False,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if res.returncode != 0:
                    raise EnvelopeError(f"{exe} failed (exit {res.returncode})")
            finally:
                os.close(fd_pk)
                os.close(fd_sk)
            with open(pkp, "rb") as fh:
                pk = fh.read()
            with open(skp, "rb") as fh:
                sk = fh.read()
            _wipe_file(skp)
    else:
        raise EnvelopeError(
            f"Classic McEliece ({alg}) requires the 'mceliece' or 'python3-mceliece' package"
        )
    if len(pk) != pk_len or len(sk) != sk_len:
        raise EnvelopeError(f"unexpected {alg} key sizes: pk={len(pk)} sk={len(sk)}")
    return pk, sk


def mceliece_encap(alg: str, pk: bytes) -> tuple[bytes, bytes]:
    base, fast, pk_len, _, ct_len, ss_len = MCELIECE_PARAMS[alg]
    if len(pk) != pk_len:
        raise EnvelopeError(f"invalid {alg} public key size: {len(pk)} != {pk_len}")
    backend = mceliece_backend(alg)
    if backend == "python":
        import mceliece as _mc  # type: ignore
        mod = getattr(_mc, fast, None) or getattr(_mc, base)
        ct, ss = mod.enc(pk)
    elif backend == "cli":
        exe = shutil.which(f"{base}-enc")
        assert exe is not None
        with tempfile.TemporaryDirectory() as td:
            pkp = os.path.join(td, "pk")
            ssp = os.path.join(td, "ss")
            with open(pkp, "wb") as fh:
                fh.write(pk)
            fd_pk = os.open(pkp, os.O_RDONLY)
            fd_ss = os.open(ssp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                def _dup():
                    a, b = fd_pk, fd_ss
                    if b == 4:
                        b = os.dup(b)
                    os.dup2(a, 4)
                    os.dup2(b, 7)
                res = subprocess.run([exe], preexec_fn=_dup, close_fds=False,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if res.returncode != 0:
                    raise EnvelopeError(f"{exe} failed (exit {res.returncode})")
                ct = res.stdout
            finally:
                os.close(fd_pk)
                os.close(fd_ss)
            with open(ssp, "rb") as fh:
                ss = fh.read()
            _wipe_file(ssp)
    else:
        raise EnvelopeError(
            f"Classic McEliece ({alg}) requires the 'mceliece' or 'python3-mceliece' package"
        )
    if len(ct) != ct_len or len(ss) != ss_len:
        raise EnvelopeError(f"unexpected {alg} encap sizes: ct={len(ct)} ss={len(ss)}")
    return ct, ss


def mceliece_decap(alg: str, sk: bytes, ct: bytes) -> bytes:
    base, fast, _, sk_len, ct_len, ss_len = MCELIECE_PARAMS[alg]
    if len(sk) != sk_len or len(ct) != ct_len:
        raise EnvelopeError(f"invalid {alg} decap input sizes")
    backend = mceliece_backend(alg)
    if backend == "python":
        import mceliece as _mc  # type: ignore
        mod = getattr(_mc, fast, None) or getattr(_mc, base)
        ss = mod.dec(ct, sk)
    elif backend == "cli":
        exe = shutil.which(f"{base}-dec")
        assert exe is not None
        with tempfile.TemporaryDirectory() as td:
            skp = os.path.join(td, "sk")
            ssp = os.path.join(td, "ss")
            fd_w = os.open(skp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd_w, "wb") as fh:
                fh.write(sk)
            fd_sk = os.open(skp, os.O_RDONLY)
            fd_ss = os.open(ssp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                def _dup():
                    a, b = fd_sk, fd_ss
                    if b == 8:
                        b = os.dup(b)
                    os.dup2(a, 8)
                    os.dup2(b, 7)
                res = subprocess.run([exe], input=ct, preexec_fn=_dup, close_fds=False,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                if res.returncode != 0:
                    raise EnvelopeError(f"{exe} failed (exit {res.returncode})")
            finally:
                os.close(fd_sk)
                os.close(fd_ss)
            with open(ssp, "rb") as fh:
                ss = fh.read()
            _wipe_file(skp)
            _wipe_file(ssp)
    else:
        raise EnvelopeError(
            f"Classic McEliece ({alg}) requires the 'mceliece' or 'python3-mceliece' package"
        )
    if len(ss) != ss_len:
        raise EnvelopeError(f"unexpected {alg} shared secret size: {len(ss)}")
    return ss


def ml_kem_encap(pub_path: str) -> tuple[str, str, bytes, bytes]:
    alg = _detect_openssl_alg(pub_path, ML_KEM_ALGS, is_pub=True, label="ML-KEM public")
    fpr = openssl_fpr(pub_path=pub_path)
    with tempfile.TemporaryDirectory() as td:
        ctp = os.path.join(td, "ct")
        ssp = os.path.join(td, "ss")
        _touch_0600(ssp)
        _run(["openssl", "pkeyutl", "-encap", "-pubin", "-inkey", pub_path, "-out", ctp, "-secret", ssp])
        with open(ctp, "rb") as f1, open(ssp, "rb") as f2:
            ct, ss = f1.read(), f2.read()
        _wipe_file(ssp)
        return alg, fpr, ct, ss


def ml_kem_decap(sec_path: str, ct: bytes, expect_alg: str | None = None) -> bytes:
    alg = _detect_openssl_alg(sec_path, ML_KEM_ALGS, is_pub=False, label="ML-KEM secret")
    if expect_alg and alg != expect_alg:
        raise EnvelopeError(f"kit requires {expect_alg} but local ML-KEM secret is {alg}")
    with tempfile.TemporaryDirectory() as td:
        ctp = os.path.join(td, "ct")
        ssp = os.path.join(td, "ss")
        with open(ctp, "wb") as fh:
            fh.write(ct)
        _touch_0600(ssp)
        _run(["openssl", "pkeyutl", "-decap", "-inkey", sec_path, "-in", ctp, "-secret", ssp])
        with open(ssp, "rb") as fh:
            ss = fh.read()
        _wipe_file(ssp)
        return ss


def slh_sign(sec_path: str, msg: bytes) -> bytes:
    _detect_openssl_alg(sec_path, SLH_DSA_ALGS, is_pub=False, label="SLH-DSA secret")
    with tempfile.TemporaryDirectory() as td:
        mp = os.path.join(td, "msg")
        sp = os.path.join(td, "sig")
        with open(mp, "wb") as fh:
            fh.write(msg)
        _run(["openssl", "pkeyutl", "-sign", "-inkey", sec_path, "-in", mp, "-out", sp])
        with open(sp, "rb") as fh:
            return fh.read()


def slh_verify(pub_path: str, msg: bytes, sig: bytes, expect_alg: str | None = None) -> None:
    alg = _detect_openssl_alg(pub_path, SLH_DSA_ALGS, is_pub=True, label="SLH-DSA public")
    if expect_alg and alg != expect_alg:
        raise EnvelopeError(f"kit signature claims {expect_alg} but local public key is {alg}")
    with tempfile.TemporaryDirectory() as td:
        mp = os.path.join(td, "msg")
        sp = os.path.join(td, "sig")
        with open(mp, "wb") as fh:
            fh.write(msg)
        with open(sp, "wb") as fh:
            fh.write(sig)
        _run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_path, "-in", mp, "-sigfile", sp])


# ---- Header inspection & STREAM wrap / unwrap --------------------------------

def read_header_line(fp) -> bytes:
    buf = fp.readline(MAX_HEADER_BYTES + 1)
    if len(buf) > MAX_HEADER_BYTES:
        raise EnvelopeError("envelope header exceeds maximum allowed size")
    return buf


def parse_info(path: str) -> dict:
    with open(path, "rb") as fp:
        line = read_header_line(fp)
    if line.startswith(PQ3_PREFIX):
        try:
            hdr = json.loads(line[len(PQ3_PREFIX) :].rstrip(b"\r\n").decode("ascii"))
        except Exception as exc:
            raise EnvelopeError(f"corrupt TIMECRATE-PQ3 header: {exc}") from exc
        if hdr.get("v") != 3 or not isinstance(hdr.get("kems"), list) or not hdr["kems"]:
            raise EnvelopeError("invalid TIMECRATE-PQ3 header fields")
        if not isinstance(hdr.get("sig"), dict):
            raise EnvelopeError("TIMECRATE-PQ3 header missing mandatory signature metadata")
        return {
            "format": "pq3",
            "version": 3,
            "payload": hdr.get("payload", "tar.zst"),
            "aead": hdr.get("aead", ""),
            "chunk": hdr.get("chunk", 0),
            "kems": [{"alg": k.get("alg", ""), "fpr": k.get("fpr", "")} for k in hdr["kems"]],
            "sig": hdr.get("sig"),
        }
    if line.startswith(PQ2_PREFIX):
        try:
            hdr = json.loads(line[len(PQ2_PREFIX) :].rstrip(b"\r\n").decode("ascii"))
        except Exception as exc:
            raise EnvelopeError(f"corrupt TIMECRATE-PQ2 header: {exc}") from exc
        if hdr.get("v") != 2 or not isinstance(hdr.get("kems"), list) or not hdr["kems"]:
            raise EnvelopeError("invalid TIMECRATE-PQ2 header fields")
        return {
            "format": "pq2",
            "version": 2,
            "payload": hdr.get("payload", "gpg"),
            "aead": hdr.get("aead", ""),
            "chunk": hdr.get("chunk", 0),
            "kems": [{"alg": k.get("alg", ""), "fpr": k.get("fpr", "")} for k in hdr["kems"]],
            "sig": hdr.get("sig"),
        }
    if line.startswith(PQ1_PREFIX):
        parts = line.rstrip(b"\r\n").decode("ascii", errors="replace").split(" ")
        if len(parts) < 4:
            raise EnvelopeError("corrupt TIMECRATE-PQ1 header")
        return {
            "format": "pq1",
            "version": 1,
            "payload": "gpg",
            "aead": "GPG-AES256",
            "kems": [{"alg": parts[1], "fpr": parts[2]}],
            "sig": None,
        }
    return {"format": "classic", "version": 0, "payload": "gpg", "aead": "", "kems": [], "sig": None}


def _read_exact(fp, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = fp.read(n - len(buf))
        if not chunk:
            raise EnvelopeError("unexpected end of stream (truncated kit)")
        buf.extend(chunk)
    return bytes(buf)


def cmd_wrap(args) -> int:
    fmt = args.format
    if fmt == "pq3":
        version = 3
        prefix = PQ3_PREFIX
        sig_magic = SIG_MAGIC_V3
        sig_domain = b"TIMECRATE-PQ3-SIG\x00"
    elif fmt == "pq2":
        version = 2
        prefix = PQ2_PREFIX
        sig_magic = SIG_MAGIC_V2
        sig_domain = b"TIMECRATE-PQ2-SIG\x00"
    else:
        raise EnvelopeError(f"unsupported wrap format: {fmt}")

    chunk_size = args.chunk
    if not (MIN_CHUNK <= chunk_size <= MAX_CHUNK):
        raise EnvelopeError(f"chunk size must be between {MIN_CHUNK} and {MAX_CHUNK}")

    kems_meta = []
    kem_secrets: list[tuple[str, bytes]] = []
    seen_algs: set[str] = set()

    if args.ml_kem_pub:
        alg, fpr, ct, ss = ml_kem_encap(args.ml_kem_pub)
        if alg in seen_algs:
            raise EnvelopeError(f"duplicate KEM algorithm: {alg}")
        seen_algs.add(alg)
        kems_meta.append({"alg": alg, "fpr": fpr, "ct": base64.b64encode(ct).decode("ascii")})
        kem_secrets.append((alg, ss))

    if args.mceliece_pub:
        with open(args.mceliece_pub, "rb") as fh:
            alg, pk, _meta = unarmor_mceliece(fh.read(), "PUBLIC KEY")
        if alg in seen_algs:
            raise EnvelopeError(f"duplicate KEM algorithm: {alg}")
        seen_algs.add(alg)
        fpr = hashlib.sha256(pk).hexdigest()
        ct, ss = mceliece_encap(alg, pk)
        kems_meta.append({"alg": alg, "fpr": fpr, "ct": base64.b64encode(ct).decode("ascii")})
        kem_secrets.append((alg, ss))

    if not kems_meta:
        raise EnvelopeError("at least one KEM public key is required")

    sig_meta = None
    if args.sig_secret:
        sig_alg = _detect_openssl_alg(args.sig_secret, SLH_DSA_ALGS, is_pub=False, label="SLH-DSA secret")
        sec_pub_der = openssl_pub_der(sec_path=args.sig_secret)
        sig_fpr = hashlib.sha256(sec_pub_der).hexdigest()
        if args.sig_public and os.path.isfile(args.sig_public):
            pub_fpr = openssl_fpr(pub_path=args.sig_public)
            if pub_fpr != sig_fpr:
                raise EnvelopeError(
                    f"SLH-DSA public key ({pub_fpr[:16]}...) does not match signing secret ({sig_fpr[:16]}...)"
                )
        sig_meta = {"alg": sig_alg, "fpr": sig_fpr}
    elif version == 3:
        raise EnvelopeError("TIMECRATE-PQ3 requires an SLH-DSA signing secret (--sig-secret)")

    salt = os.urandom(32)
    hdr: dict = {
        "v": version,
        "aead": "AES-256-GCM",
        "chunk": chunk_size,
        "salt": base64.b64encode(salt).decode("ascii"),
        "kems": kems_meta,
        "sig": sig_meta,
    }
    if version == 3:
        hdr["payload"] = args.payload or "tar.zst"

    header_line = prefix + json.dumps(hdr, separators=(",", ":"), sort_keys=True).encode("ascii")
    if len(header_line) > MAX_HEADER_BYTES - 1:
        raise EnvelopeError("constructed header exceeds maximum size")
    header_hash = hashlib.sha512(header_line).digest()
    key, nonce_prefix = derive_stream_keys(version, kem_secrets, salt, header_hash)

    in_fp = sys.stdin.buffer if args.input == "-" else open(args.input, "rb")
    out_fp = sys.stdout.buffer if args.output == "-" else open(args.output, "wb")
    stream_sha512 = hashlib.sha512()
    file_sha256 = hashlib.sha256() if args.sha256_out else None

    def emit(data: bytes, into_sig_hash: bool = True):
        out_fp.write(data)
        if into_sig_hash:
            stream_sha512.update(data)
        if file_sha256 is not None:
            file_sha256.update(data)

    try:
        emit(header_line + b"\n")
        idx = 0
        # Read one chunk ahead so we know whether the current chunk is final.
        cur = in_fp.read(chunk_size)
        while True:
            nxt = in_fp.read(chunk_size) if cur else b""
            is_final = 1 if not nxt else 0
            nonce = nonce_prefix + struct.pack(">Q", idx)
            aad = header_hash + struct.pack(">QBI", idx, is_final, len(cur))
            ct, tag = gcm_encrypt(key, nonce, aad, cur)
            emit(struct.pack(">BI", is_final, len(cur)) + ct + tag)
            idx += 1
            if is_final:
                break
            cur = nxt

        if sig_meta is not None:
            sig_msg = sig_domain + stream_sha512.digest()
            sig_bytes = slh_sign(args.sig_secret, sig_msg)
            emit(sig_magic + struct.pack(">I", len(sig_bytes)) + sig_bytes, into_sig_hash=False)
        out_fp.flush()
    finally:
        if in_fp is not sys.stdin.buffer:
            in_fp.close()
        if out_fp is not sys.stdout.buffer:
            out_fp.close()

    if args.sha256_out and file_sha256 is not None:
        label = args.sha256_name or os.path.basename(args.output)
        with open(args.sha256_out, "w", encoding="ascii") as sf:
            sf.write(f"{file_sha256.hexdigest()}  {label}\n")
    return 0


def cmd_unwrap(args) -> int:
    if args.input == "-":
        raise EnvelopeError("unwrap requires a seekable file path (so signatures verify before plaintext)")

    with open(args.input, "rb") as fp:
        raw_line = read_header_line(fp)
        if raw_line.startswith(PQ3_PREFIX) and raw_line.endswith(b"\n"):
            version = 3
            prefix = PQ3_PREFIX
            sig_magic = SIG_MAGIC_V3
            sig_domain = b"TIMECRATE-PQ3-SIG\x00"
        elif raw_line.startswith(PQ2_PREFIX) and raw_line.endswith(b"\n"):
            version = 2
            prefix = PQ2_PREFIX
            sig_magic = SIG_MAGIC_V2
            sig_domain = b"TIMECRATE-PQ2-SIG\x00"
        else:
            raise EnvelopeError("not a TIMECRATE-PQ3 or TIMECRATE-PQ2 envelope")

        header_line = raw_line[:-1]
        try:
            hdr = json.loads(header_line[len(prefix) :].decode("ascii"))
        except Exception as exc:
            raise EnvelopeError(f"corrupt TIMECRATE-PQ{version} header: {exc}") from exc

        if hdr.get("v") != version or hdr.get("aead") != "AES-256-GCM":
            raise EnvelopeError(f"unsupported PQ{version} version/AEAD: v={hdr.get('v')} aead={hdr.get('aead')}")
        chunk_max = hdr.get("chunk", 0)
        if not isinstance(chunk_max, int) or not (MIN_CHUNK <= chunk_max <= MAX_CHUNK):
            raise EnvelopeError("invalid chunk size in header")
        salt = base64.b64decode(hdr.get("salt", ""), validate=True)
        if len(salt) != 32:
            raise EnvelopeError("invalid salt length")
        kems = hdr.get("kems")
        if not isinstance(kems, list) or not kems:
            raise EnvelopeError("header lists no KEMs")

        # Reject duplicate KEM algorithms in the header.
        seen_kems: set[str] = set()
        for entry in kems:
            if not isinstance(entry, dict):
                raise EnvelopeError("corrupt KEM entry in header")
            kalg = entry.get("alg", "")
            if not kalg or kalg in seen_kems:
                raise EnvelopeError(f"invalid or duplicate KEM algorithm in header: '{kalg}'")
            seen_kems.add(kalg)

        sig_meta = hdr.get("sig")
        require_sig = args.require_sig or (version == 3)
        if require_sig and not isinstance(sig_meta, dict):
            raise EnvelopeError("kit carries no post-quantum signature (mandatory for TIMECRATE-PQ3 / policy)")

        body_offset = fp.tell()

        # Pass 1: verify outer PQ signature BEFORE decapsulating or writing plaintext.
        if sig_meta is not None:
            if not isinstance(sig_meta, dict):
                raise EnvelopeError("corrupt signature metadata in header")
            sig_alg = sig_meta.get("alg", "")
            sig_fpr = sig_meta.get("fpr", "")
            if sig_alg not in SLH_DSA_ALGS:
                raise EnvelopeError(f"unsupported PQ signature algorithm: {sig_alg}")
            if not args.sig_public or not os.path.isfile(args.sig_public):
                raise EnvelopeError(
                    f"kit is signed with {sig_alg} ({sig_fpr[:16]}...) but no PQ signing public key was provided"
                )
            pub_fpr = openssl_fpr(pub_path=args.sig_public)
            if pub_fpr != sig_fpr:
                raise EnvelopeError(
                    f"PQ signing public key mismatch: kit claims {sig_fpr}, local public key is {pub_fpr}"
                )
            if args.expect_sig_fpr and sig_fpr != args.expect_sig_fpr:
                raise EnvelopeError(
                    f"kit signed by UNEXPECTED PQ key {sig_fpr} (expected {args.expect_sig_fpr})"
                )
            h512 = hashlib.sha512()
            h512.update(raw_line)
            while True:
                rec_hdr = _read_exact(fp, 5)
                flags, clen = struct.unpack(">BI", rec_hdr)
                if flags not in (0, 1) or clen > chunk_max:
                    raise EnvelopeError("corrupt chunk framing during signature verification")
                h512.update(rec_hdr)
                rem = clen + 16
                while rem > 0:
                    piece = fp.read(min(rem, 262144))
                    if not piece:
                        raise EnvelopeError("truncated chunk during signature verification")
                    h512.update(piece)
                    rem -= len(piece)
                if flags == 1:
                    break
            magic = _read_exact(fp, len(sig_magic))
            if magic != sig_magic:
                raise EnvelopeError("missing or corrupt PQ signature trailer")
            (sig_len,) = struct.unpack(">I", _read_exact(fp, 4))
            if sig_len == 0 or sig_len > 256 * 1024:
                raise EnvelopeError(f"invalid PQ signature length: {sig_len}")
            sig_bytes = _read_exact(fp, sig_len)
            if fp.read(1):
                raise EnvelopeError("unexpected trailing bytes after PQ signature trailer")
            slh_verify(args.sig_public, sig_domain + h512.digest(), sig_bytes, expect_alg=sig_alg)
            if args.verify_sig_only:
                print(json.dumps({"verified": True, "version": version, "alg": sig_alg, "fpr": sig_fpr}))
                return 0
            fp.seek(body_offset)
        elif args.verify_sig_only:
            raise EnvelopeError("kit carries no post-quantum signature")

        # Decapsulate every KEM in header order.
        kem_secrets: list[tuple[str, bytes]] = []
        for entry in kems:
            alg = entry.get("alg", "")
            fpr = entry.get("fpr", "")
            ct = base64.b64decode(entry.get("ct", ""), validate=True)
            if alg in ML_KEM_ALGS:
                if not args.ml_kem_secret or not os.path.isfile(args.ml_kem_secret):
                    raise EnvelopeError(
                        f"kit requires {alg} secret key ({fpr[:16]}...) — restore it from your recovery sheet"
                    )
                # Always derive fingerprint from the secret key actually used to decapsulate.
                have_fpr = openssl_fpr(sec_path=args.ml_kem_secret)
                if args.ml_kem_public and os.path.isfile(args.ml_kem_public):
                    pub_fpr = openssl_fpr(pub_path=args.ml_kem_public)
                    if pub_fpr != have_fpr:
                        raise EnvelopeError(
                            f"local ML-KEM public key ({pub_fpr[:16]}...) does not match secret ({have_fpr[:16]}...)"
                        )
                if have_fpr != fpr:
                    raise EnvelopeError(
                        f"kit was wrapped for {alg} key {fpr} but this box holds {have_fpr}"
                    )
                kem_secrets.append((alg, ml_kem_decap(args.ml_kem_secret, ct, expect_alg=alg)))
            elif alg in MCELIECE_PARAMS:
                if not args.mceliece_secret or not os.path.isfile(args.mceliece_secret):
                    raise EnvelopeError(
                        f"kit requires {alg} secret key ({fpr[:16]}...) — restore it from your recovery sheet"
                    )
                with open(args.mceliece_secret, "rb") as fh:
                    sk_alg, sk_raw, sk_meta = unarmor_mceliece(fh.read(), "SECRET KEY")
                if sk_alg != alg:
                    raise EnvelopeError(f"kit requires {alg} but local Classic McEliece secret is {sk_alg}")
                if sk_meta.get("Pubkey-SHA256") and sk_meta["Pubkey-SHA256"] != fpr:
                    raise EnvelopeError(
                        f"kit was wrapped for {alg} key {fpr} but local secret matches {sk_meta['Pubkey-SHA256']}"
                    )
                if args.mceliece_public and os.path.isfile(args.mceliece_public):
                    with open(args.mceliece_public, "rb") as fh:
                        pk_alg, pk_raw, _ = unarmor_mceliece(fh.read(), "PUBLIC KEY")
                    if pk_alg != alg or hashlib.sha256(pk_raw).hexdigest() != fpr:
                        raise EnvelopeError(f"kit was wrapped for {alg} key {fpr} (public key mismatch)")
                kem_secrets.append((alg, mceliece_decap(alg, sk_raw, ct)))
            else:
                raise EnvelopeError(f"unsupported KEM algorithm in kit: '{alg}' — upgrade timecrate")

        header_hash = hashlib.sha512(header_line).digest()
        key, nonce_prefix = derive_stream_keys(version, kem_secrets, salt, header_hash)

        # Decrypt chunks; atomic write when targeting a file.
        tmp_out = None
        if args.output == "-":
            out_fp = sys.stdout.buffer
        else:
            out_dir = os.path.dirname(os.path.abspath(args.output)) or "."
            fd, tmp_out = tempfile.mkstemp(prefix=".pq-unwrap-", dir=out_dir)
            os.fchmod(fd, 0o600)
            out_fp = os.fdopen(fd, "wb")

        try:
            idx = 0
            while True:
                rec_hdr = _read_exact(fp, 5)
                flags, clen = struct.unpack(">BI", rec_hdr)
                if flags not in (0, 1) or clen > chunk_max:
                    raise EnvelopeError("corrupt chunk framing")
                ct = _read_exact(fp, clen) if clen else b""
                tag = _read_exact(fp, 16)
                nonce = nonce_prefix + struct.pack(">Q", idx)
                aad = header_hash + struct.pack(">QBI", idx, flags, clen)
                pt = gcm_decrypt(key, nonce, aad, ct, tag)
                if pt:
                    out_fp.write(pt)
                idx += 1
                if flags == 1:
                    break

            if sig_meta is not None:
                magic = _read_exact(fp, len(sig_magic))
                if magic != sig_magic:
                    raise EnvelopeError("corrupt signature trailer after body")
                (sig_len,) = struct.unpack(">I", _read_exact(fp, 4))
                _read_exact(fp, sig_len)
            if fp.read(1):
                raise EnvelopeError("unexpected trailing bytes after final chunk")

            out_fp.flush()
            if tmp_out is not None:
                out_fp.close()
                os.replace(tmp_out, args.output)
                tmp_out = None
        except Exception:
            if tmp_out is not None:
                try:
                    out_fp.close()
                except Exception:
                    pass
                try:
                    os.unlink(tmp_out)
                except OSError:
                    pass
            raise
    return 0


def cmd_keygen(args) -> int:
    alg = args.alg
    os.makedirs(os.path.dirname(os.path.abspath(args.secret)) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(os.path.abspath(args.public)) or ".", exist_ok=True)
    if alg in ML_KEM_ALGS or alg in SLH_DSA_ALGS:
        _touch_0600(args.secret)
        _run(["openssl", "genpkey", "-algorithm", alg, "-out", args.secret])
        os.chmod(args.secret, 0o600)
        _run(["openssl", "pkey", "-in", args.secret, "-pubout", "-out", args.public])
        os.chmod(args.public, 0o644)
        print(openssl_fpr(pub_path=args.public))
        return 0
    if alg in MCELIECE_PARAMS:
        pk, sk = mceliece_keygen(alg)
        fpr = hashlib.sha256(pk).hexdigest()
        sk_armored = armor_mceliece("SECRET KEY", alg, sk, {"Pubkey-SHA256": fpr})
        pk_armored = armor_mceliece("PUBLIC KEY", alg, pk)
        fd_s = os.open(args.secret, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd_s, "wb") as fh:
            fh.write(sk_armored)
        fd_p = os.open(args.public, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd_p, "wb") as fh:
            fh.write(pk_armored)
        print(fpr)
        return 0
    raise EnvelopeError(f"unsupported keygen algorithm: {alg}")


def cmd_seed_export(args) -> int:
    """Export an ML-KEM secret key in compact RFC/NIST seed-only PKCS#8 PEM (~172 bytes)."""
    _detect_openssl_alg(args.secret, ML_KEM_ALGS, is_pub=False, label="ML-KEM secret")
    orig_fpr = openssl_fpr(sec_path=args.secret)
    res = _run(
        ["openssl", "pkey", "-in", args.secret, "-provparam", "ml-kem.output_formats=seed-only"],
        check=False,
    )
    if res.returncode != 0 or b"BEGIN PRIVATE KEY" not in res.stdout:
        raise EnvelopeError("this OpenSSL build does not support ML-KEM seed-only export")
    # Verify the exported seed PEM derives the exact same public key before emitting it.
    with tempfile.TemporaryDirectory() as td:
        sp = os.path.join(td, "seed.pem")
        fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(res.stdout)
        check_fpr = openssl_fpr(sec_path=sp)
        _wipe_file(sp)
    if check_fpr != orig_fpr:
        raise EnvelopeError("seed-only ML-KEM export fingerprint verification failed")
    if args.output and args.output != "-":
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(res.stdout)
    else:
        sys.stdout.buffer.write(res.stdout)
    return 0


def cmd_fpr(args) -> int:
    if args.alg in MCELIECE_PARAMS or args.alg == "mceliece":
        if args.public and os.path.isfile(args.public):
            with open(args.public, "rb") as fh:
                _, pk, _ = unarmor_mceliece(fh.read(), "PUBLIC KEY")
            print(hashlib.sha256(pk).hexdigest())
            return 0
        if args.secret and os.path.isfile(args.secret):
            with open(args.secret, "rb") as fh:
                _, _, meta = unarmor_mceliece(fh.read(), "SECRET KEY")
            if meta.get("Pubkey-SHA256"):
                print(meta["Pubkey-SHA256"])
                return 0
        return 1
    print(openssl_fpr(pub_path=args.public, sec_path=args.secret))
    return 0


def cmd_validate(args) -> int:
    with open(args.path, "rb") as fh:
        data = fh.read()
    if data.startswith(b"-----BEGIN TIMECRATE "):
        if b"SECRET KEY-----" in data.splitlines()[0]:
            alg, raw, meta = unarmor_mceliece(data, "SECRET KEY")
            _, _, _, sk_len, _, _ = MCELIECE_PARAMS[alg]
            if len(raw) != sk_len:
                raise EnvelopeError(f"invalid {alg} secret key length: {len(raw)} != {sk_len}")
            print(json.dumps({"kind": "mceliece-secret", "alg": alg, "fpr": meta.get("Pubkey-SHA256", "")}))
            return 0
        alg, raw, _ = unarmor_mceliece(data, "PUBLIC KEY")
        _, _, pk_len, _, _, _ = MCELIECE_PARAMS[alg]
        if len(raw) != pk_len:
            raise EnvelopeError(f"invalid {alg} public key length: {len(raw)} != {pk_len}")
        print(json.dumps({"kind": "mceliece-public", "alg": alg, "fpr": hashlib.sha256(raw).hexdigest()}))
        return 0

    # OpenSSL PEM private or public key
    res_sec = _run(["openssl", "pkey", "-in", args.path, "-text", "-noout"], check=False)
    if res_sec.returncode == 0:
        txt = res_sec.stdout.decode("utf-8", "replace")
        for alg in ML_KEM_ALGS:
            if alg in txt:
                fpr = openssl_fpr(sec_path=args.path)
                print(json.dumps({"kind": "ml-kem-secret", "alg": alg, "fpr": fpr}))
                return 0
        for alg in SLH_DSA_ALGS:
            if alg in txt:
                fpr = openssl_fpr(sec_path=args.path)
                print(json.dumps({"kind": "slh-dsa-secret", "alg": alg, "fpr": fpr}))
                return 0
        raise EnvelopeError("file is an OpenSSL private key, but not an ML-KEM or SLH-DSA key")

    res_pub = _run(["openssl", "pkey", "-pubin", "-in", args.path, "-text", "-noout"], check=False)
    if res_pub.returncode == 0:
        txt = res_pub.stdout.decode("utf-8", "replace")
        for alg in ML_KEM_ALGS:
            if alg in txt:
                fpr = openssl_fpr(pub_path=args.path)
                print(json.dumps({"kind": "ml-kem-public", "alg": alg, "fpr": fpr}))
                return 0
        for alg in SLH_DSA_ALGS:
            if alg in txt:
                fpr = openssl_fpr(pub_path=args.path)
                print(json.dumps({"kind": "slh-dsa-public", "alg": alg, "fpr": fpr}))
                return 0
        raise EnvelopeError("file is an OpenSSL public key, but not an ML-KEM or SLH-DSA key")

    raise EnvelopeError("unrecognized post-quantum key file")


def cmd_capabilities(_args) -> int:
    mc_be = mceliece_backend("Classic-McEliece-6960119")
    has_ml = openssl_has_kem("ML-KEM-1024")
    has_slh = openssl_has_sig("SLH-DSA-SHA2-256f")
    print(json.dumps({
        "pq3": has_ml and has_slh,
        "ml_kem": has_ml,
        "slh_dsa": has_slh,
        "mceliece": bool(mc_be),
        "mceliece_backend": mc_be,
        "aead": True,
    }))
    return 0


def cmd_selftest(_args) -> int:
    if not openssl_has_kem("ML-KEM-1024"):
        raise EnvelopeError("selftest requires OpenSSL 3.5+ with ML-KEM-1024")
    has_slh = openssl_has_sig("SLH-DSA-SHA2-256f")
    if not has_slh:
        raise EnvelopeError("selftest requires OpenSSL 3.5+ with SLH-DSA-SHA2-256f")
    has_mc = bool(mceliece_backend("Classic-McEliece-6960119"))
    with tempfile.TemporaryDirectory() as td:
        ml_sk, ml_pk = os.path.join(td, "ml.sk"), os.path.join(td, "ml.pk")
        cmd_keygen(argparse.Namespace(alg="ML-KEM-1024", secret=ml_sk, public=ml_pk))
        slh_sk, slh_pk = os.path.join(td, "slh.sk"), os.path.join(td, "slh.pk")
        cmd_keygen(argparse.Namespace(alg="SLH-DSA-SHA2-256f", secret=slh_sk, public=slh_pk))
        slh_sk2, slh_pk2 = os.path.join(td, "slh2.sk"), os.path.join(td, "slh2.pk")
        cmd_keygen(argparse.Namespace(alg="SLH-DSA-SHA2-256f", secret=slh_sk2, public=slh_pk2))
        mc_sk = mc_pk = None
        if has_mc:
            mc_sk, mc_pk = os.path.join(td, "mc.sk"), os.path.join(td, "mc.pk")
            cmd_keygen(argparse.Namespace(alg="Classic-McEliece-6960119", secret=mc_sk, public=mc_pk))

        plain = os.urandom(200_000) + b"TIMECRATE-PQ3-SELFTEST"
        inp = os.path.join(td, "plain.bin")
        wrapped = os.path.join(td, "kit.pq3")
        sha_out = os.path.join(td, "kit.sha256")
        unwrapped = os.path.join(td, "out.bin")
        with open(inp, "wb") as fh:
            fh.write(plain)

        # PQ3 refuses unsigned wrap
        try:
            cmd_wrap(argparse.Namespace(
                format="pq3", payload="tar.zst", input=inp, output=os.path.join(td, "nosig.pq3"),
                chunk=65536, ml_kem_pub=ml_pk, mceliece_pub=None,
                sig_secret=None, sig_public=None, sha256_out=None, sha256_name=None,
            ))
            raise AssertionError("unsigned PQ3 wrap was not rejected")
        except EnvelopeError:
            pass

        # PQ3 wrap + info + sha256
        cmd_wrap(argparse.Namespace(
            format="pq3", payload="tar.zst", input=inp, output=wrapped, chunk=65536,
            ml_kem_pub=ml_pk, mceliece_pub=mc_pk,
            sig_secret=slh_sk, sig_public=slh_pk,
            sha256_out=sha_out, sha256_name="kit.pq3",
        ))
        info = parse_info(wrapped)
        assert info["format"] == "pq3" and info["version"] == 3 and info["payload"] == "tar.zst"
        assert len(info["kems"]) == (2 if has_mc else 1)
        with open(sha_out, encoding="ascii") as fh:
            got_sha = fh.read().split()[0]
        with open(wrapped, "rb") as fh:
            wrapped_bytes = fh.read()
        assert got_sha == hashlib.sha256(wrapped_bytes).hexdigest()

        # Round-trip unwrap with full secret key
        cmd_unwrap(argparse.Namespace(
            input=wrapped, output=unwrapped,
            ml_kem_secret=ml_sk, ml_kem_public=None,
            mceliece_secret=mc_sk, mceliece_public=None,
            sig_public=slh_pk, expect_sig_fpr=openssl_fpr(pub_path=slh_pk),
            require_sig=True, verify_sig_only=False,
        ))
        with open(unwrapped, "rb") as fh:
            assert fh.read() == plain

        # Seed-only ML-KEM export + unwrap proof (~172 byte QR-friendly PEM)
        ml_seed = os.path.join(td, "ml.seed.sk")
        cmd_seed_export(argparse.Namespace(secret=ml_sk, output=ml_seed))
        assert os.path.getsize(ml_seed) < 512
        unwrapped_seed = os.path.join(td, "out-seed.bin")
        cmd_unwrap(argparse.Namespace(
            input=wrapped, output=unwrapped_seed,
            ml_kem_secret=ml_seed, ml_kem_public=None,
            mceliece_secret=mc_sk, mceliece_public=None,
            sig_public=slh_pk, expect_sig_fpr=openssl_fpr(pub_path=slh_pk),
            require_sig=True, verify_sig_only=False,
        ))
        with open(unwrapped_seed, "rb") as fh:
            assert fh.read() == plain

        # Wrong-signer rejection
        try:
            cmd_unwrap(argparse.Namespace(
                input=wrapped, output=os.path.join(td, "wrongsig.bin"),
                ml_kem_secret=ml_sk, ml_kem_public=ml_pk,
                mceliece_secret=mc_sk, mceliece_public=mc_pk,
                sig_public=slh_pk, expect_sig_fpr=openssl_fpr(pub_path=slh_pk2),
                require_sig=True, verify_sig_only=False,
            ))
            raise AssertionError("wrong expected signer was not rejected")
        except EnvelopeError:
            pass

        # Tamper test 1: flip 1 byte in ciphertext body
        raw = bytearray(wrapped_bytes)
        nl = raw.index(b"\n")
        raw[nl + 20] ^= 0xFF
        tampered = os.path.join(td, "tampered.pq3")
        with open(tampered, "wb") as fh:
            fh.write(raw)
        try:
            cmd_unwrap(argparse.Namespace(
                input=tampered, output=os.path.join(td, "bad.bin"),
                ml_kem_secret=ml_sk, ml_kem_public=ml_pk,
                mceliece_secret=mc_sk, mceliece_public=mc_pk,
                sig_public=slh_pk, expect_sig_fpr=None,
                require_sig=True, verify_sig_only=False,
            ))
            raise AssertionError("tampered body was not rejected")
        except EnvelopeError:
            pass

        # Tamper test 2: flip 1 byte in header JSON (AAD + sig binding)
        raw2 = bytearray(wrapped_bytes)
        idx_s = raw2.index(b'"salt":"') + 8
        raw2[idx_s] = ord("A") if raw2[idx_s] != ord("A") else ord("B")
        tampered2 = os.path.join(td, "tampered-hdr.pq3")
        with open(tampered2, "wb") as fh:
            fh.write(raw2)
        try:
            cmd_unwrap(argparse.Namespace(
                input=tampered2, output=os.path.join(td, "bad2.bin"),
                ml_kem_secret=ml_sk, ml_kem_public=ml_pk,
                mceliece_secret=mc_sk, mceliece_public=mc_pk,
                sig_public=slh_pk, expect_sig_fpr=None,
                require_sig=True, verify_sig_only=False,
            ))
            raise AssertionError("tampered header was not rejected")
        except EnvelopeError:
            pass

        # Tamper test 3: truncated kit
        trunc = os.path.join(td, "trunc.pq3")
        with open(trunc, "wb") as fh:
            fh.write(wrapped_bytes[:-50])
        try:
            cmd_unwrap(argparse.Namespace(
                input=trunc, output=os.path.join(td, "bad3.bin"),
                ml_kem_secret=ml_sk, ml_kem_public=ml_pk,
                mceliece_secret=mc_sk, mceliece_public=mc_pk,
                sig_public=slh_pk, expect_sig_fpr=None,
                require_sig=True, verify_sig_only=False,
            ))
            raise AssertionError("truncated kit was not rejected")
        except EnvelopeError:
            pass

        # Tamper test 4: non-PQ key passed as ML-KEM public key is rejected (fail closed)
        rsa_sk, rsa_pk = os.path.join(td, "rsa.sk"), os.path.join(td, "rsa.pk")
        _run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", rsa_sk])
        _run(["openssl", "pkey", "-in", rsa_sk, "-pubout", "-out", rsa_pk])
        try:
            cmd_wrap(argparse.Namespace(
                format="pq3", payload="tar.zst", input=inp, output=os.path.join(td, "rsa.pq3"),
                chunk=65536, ml_kem_pub=rsa_pk, mceliece_pub=None,
                sig_secret=slh_sk, sig_public=slh_pk, sha256_out=None, sha256_name=None,
            ))
            raise AssertionError("non-ML-KEM RSA key was not rejected")
        except EnvelopeError:
            pass

        # Backward-compatibility check: legacy PQ2 wrap + unwrap still passes
        wrapped_pq2 = os.path.join(td, "kit.pq2")
        unwrapped_pq2 = os.path.join(td, "out.pq2.bin")
        cmd_wrap(argparse.Namespace(
            format="pq2", payload="gpg", input=inp, output=wrapped_pq2, chunk=65536,
            ml_kem_pub=ml_pk, mceliece_pub=mc_pk,
            sig_secret=slh_sk, sig_public=slh_pk, sha256_out=None, sha256_name=None,
        ))
        assert parse_info(wrapped_pq2)["format"] == "pq2"
        cmd_unwrap(argparse.Namespace(
            input=wrapped_pq2, output=unwrapped_pq2,
            ml_kem_secret=ml_sk, ml_kem_public=ml_pk,
            mceliece_secret=mc_sk, mceliece_public=mc_pk,
            sig_public=slh_pk, expect_sig_fpr=openssl_fpr(pub_path=slh_pk),
            require_sig=True, verify_sig_only=False,
        ))
        with open(unwrapped_pq2, "rb") as fh:
            assert fh.read() == plain

    print(
        f"PQ3 SELFTEST OK (ML-KEM-1024=yes, SLH-DSA-SHA2-256f=yes, "
        f"Classic-McEliece={'yes' if has_mc else 'no'}, "
        f"seed-export=verified, AEAD+AAD+sig+truncation+tamper+PQ2-compat=verified)"
    )
    return 0


def main() -> int:
    p = argparse.ArgumentParser(prog="pq-envelope.py")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("capabilities")
    sub.add_parser("selftest")

    p_info = sub.add_parser("info")
    p_info.add_argument("path")

    p_val = sub.add_parser("validate")
    p_val.add_argument("path")

    p_kg = sub.add_parser("keygen")
    p_kg.add_argument("--alg", required=True)
    p_kg.add_argument("--secret", required=True)
    p_kg.add_argument("--public", required=True)

    p_se = sub.add_parser("seed-export")
    p_se.add_argument("--secret", required=True)
    p_se.add_argument("--output", default="-")

    p_fpr = sub.add_parser("fpr")
    p_fpr.add_argument("--alg", default="ML-KEM-1024")
    p_fpr.add_argument("--public", default=None)
    p_fpr.add_argument("--secret", default=None)

    p_w = sub.add_parser("wrap")
    p_w.add_argument("--format", choices=("pq3", "pq2"), default="pq3")
    p_w.add_argument("--payload", default="tar.zst")
    p_w.add_argument("--input", default="-")
    p_w.add_argument("--output", default="-")
    p_w.add_argument("--chunk", type=int, default=DEFAULT_CHUNK)
    p_w.add_argument("--ml-kem-pub", default=None)
    p_w.add_argument("--mceliece-pub", default=None)
    p_w.add_argument("--sig-secret", default=None)
    p_w.add_argument("--sig-public", default=None)
    p_w.add_argument("--sha256-out", default=None)
    p_w.add_argument("--sha256-name", default=None)

    p_u = sub.add_parser("unwrap")
    p_u.add_argument("--input", required=True)
    p_u.add_argument("--output", default="-")
    p_u.add_argument("--ml-kem-secret", default=None)
    p_u.add_argument("--ml-kem-public", default=None)
    p_u.add_argument("--mceliece-secret", default=None)
    p_u.add_argument("--mceliece-public", default=None)
    p_u.add_argument("--sig-public", default=None)
    p_u.add_argument("--expect-sig-fpr", default=None)
    p_u.add_argument("--require-sig", action="store_true")
    p_u.add_argument("--verify-sig-only", action="store_true")

    args = p.parse_args()
    try:
        if args.cmd == "capabilities":
            return cmd_capabilities(args)
        if args.cmd == "selftest":
            return cmd_selftest(args)
        if args.cmd == "info":
            print(json.dumps(parse_info(args.path)))
            return 0
        if args.cmd == "validate":
            return cmd_validate(args)
        if args.cmd == "keygen":
            return cmd_keygen(args)
        if args.cmd == "seed-export":
            return cmd_seed_export(args)
        if args.cmd == "fpr":
            return cmd_fpr(args)
        if args.cmd == "wrap":
            return cmd_wrap(args)
        if args.cmd == "unwrap":
            return cmd_unwrap(args)
        raise EnvelopeError(f"unknown subcommand: {args.cmd}")
    except EnvelopeError as exc:
        print(f"pq-envelope error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
