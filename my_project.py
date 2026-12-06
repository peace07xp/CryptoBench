"""
Usage:
    python my_project.py results/run-1
    python my_project.py results/run-2

Requires cryptography >= 50. Produces a CSV of *actual* measurements. Never
synthesizes results. A temporary CSV becomes raw.csv only after a complete run.
"""

import csv
import os
import platform
import ssl
import sys
import time
from pathlib import Path

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec, ed25519, mlkem, mldsa, padding, rsa, x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM, AESGCMSIV, ChaCha20Poly1305,
)

HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]
SIZES = (64, 1024, 16384, 1048576)


def rsa_gen(bits):
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return private, private.public_key()


def oaep_padding():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def rsa_encapsulate(public):
    secret = os.urandom(32)  # Deliberately INSIDE encapsulate timing
    return public.encrypt(secret, oaep_padding()), secret


def rsa_decapsulate(private, ciphertext):
    return private.decrypt(ciphertext, oaep_padding())


def ec_gen(curve):
    private = ec.generate_private_key(curve)
    return private, private.public_key()


def ec_encapsulate(public, curve):
    ephemeral = ec.generate_private_key(curve)  # INSIDE timing
    secret = ephemeral.exchange(ec.ECDH(), public)
    ciphertext = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return ciphertext, secret


def ec_decapsulate(private, ciphertext, curve):
    ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
        curve, ciphertext
    )
    return private.exchange(ec.ECDH(), ephemeral_public)


def x25519_gen():
    private = x25519.X25519PrivateKey.generate()
    return private, private.public_key()


def x25519_encapsulate(public):
    ephemeral = x25519.X25519PrivateKey.generate()  # INSIDE timing
    secret = ephemeral.exchange(public)
    ciphertext = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return ciphertext, secret


def x25519_decapsulate(private, ciphertext):
    ephemeral_public = x25519.X25519PublicKey.from_public_bytes(ciphertext)
    return private.exchange(ephemeral_public)


def kem_public_encapsulate(public):
    secret, ciphertext = public.encapsulate()  # ML-KEM API order
    return ciphertext, secret


def kem_private_decapsulate(private, ciphertext):
    return private.decapsulate(ciphertext)


def pss_padding():
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=hashes.SHA256().digest_size,
    )


def rsa_sign(private, message):
    return private.sign(message, pss_padding(), hashes.SHA256())


def rsa_verify(public, message, signature):
    return public.verify(signature, message, pss_padding(), hashes.SHA256())


def ecdsa_sign(private, message, digest):
    return private.sign(message, ec.ECDSA(digest()))


def ecdsa_verify(public, message, signature, digest):
    return public.verify(signature, message, ec.ECDSA(digest()))


def ordinary_sign(private, message):
    return private.sign(message)


def ordinary_verify(public, message, signature):
    return public.verify(signature, message)


def cryptography_openssl_version():
    # Python's ssl.OPENSSL_VERSION may differ from pyca/cryptography's OpenSSL.
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        return backend.openssl_version_text()
    except (ImportError, AttributeError):
        return "Unavailable (record manually)"


def write_environment_info(output_dir):
    """Useful for report Part 1; still confirm CPU model/RAM manually."""
    info = (
        f"Platform: {platform.platform()}\n"
        f"Architecture: {platform.machine()}\n"
        f"Logical CPU count: {os.cpu_count()}\n"
        f"Processor (may be blank in containers): {platform.processor()}\n"
        f"Python: {platform.python_version()}\n"
        f"cryptography: {cryptography.__version__}\n"
        f"cryptography OpenSSL: {cryptography_openssl_version()}\n"
        f"Python ssl OpenSSL (may differ): {ssl.OPENSSL_VERSION}\n"
        "Record CPU model, physical cores, RAM, mains/battery or VM setup manually.\n"
    )
    (output_dir / "environment.txt").write_text(info, encoding="utf-8")
    print(info)


def timed_runs(writer, part, algorithm, operation, message_bytes, action, runs=101):
    """Time only the operation; run 0 is recorded, never used in stats."""
    for run in range(runs):
        start = time.perf_counter_ns()
        action()
        elapsed = time.perf_counter_ns() - start
        writer.writerow((part, algorithm, operation, message_bytes, run, elapsed))
        # Progress for slow RSA key generation. Printing is OUTSIDE timing.
        if operation == "keygen" and algorithm.startswith("RSA"):
            print(f"  {algorithm} keygen {run + 1}/{runs}", flush=True)
    print(f"Completed {algorithm} {operation}: {runs} runs", flush=True)


def benchmark_kem(writer, algorithm, keygen, encapsulate, decapsulate):
    private, public = keygen()  # Fixed receiver key pair OUTSIDE timing
    ciphertext, expected_secret = encapsulate(public)  # Fixed ciphertext OUTSIDE timing
    assert decapsulate(private, ciphertext) == expected_secret
    print(f"Verified {algorithm} shared secret", flush=True)
    count = 21 if algorithm.startswith("RSA-OAEP") else 101
    timed_runs(writer, "kem", algorithm, "keygen", 0, keygen, count)
    timed_runs(writer, "kem", algorithm, "encapsulate", 0,
               lambda: encapsulate(public))
    timed_runs(writer, "kem", algorithm, "decapsulate", 0,
               lambda: decapsulate(private, ciphertext))


def benchmark_signature(writer, algorithm, keygen, sign, verify, message):
    private, public = keygen()  # Fixed key pair OUTSIDE timing
    signature = sign(private, message)  # Fixed signature OUTSIDE timing
    verify(public, message, signature)
    print(f"Verified {algorithm} signature", flush=True)
    count = 21 if algorithm.startswith("RSA-PSS") else 101
    timed_runs(writer, "signature", algorithm, "keygen", 0, keygen, count)
    timed_runs(writer, "signature", algorithm, "sign", 0,
               lambda: sign(private, message))
    timed_runs(writer, "signature", algorithm, "verify", 0,
               lambda: verify(public, message, signature))


def benchmark_aead(writer, algorithm, cipher_class, key_bytes, message_bytes):
    key = os.urandom(key_bytes)  # OUTSIDE timing
    message = os.urandom(message_bytes)  # OUTSIDE timing
    cipher = cipher_class(key)  # OUTSIDE timing
    nonce_for_decrypt = os.urandom(12)
    ciphertext = cipher.encrypt(nonce_for_decrypt, message, None)
    assert cipher.decrypt(nonce_for_decrypt, ciphertext, None) == message

    # Each encrypt run uses its own 12 B nonce, created BEFORE clock reads.
    for run in range(101):
        nonce = os.urandom(12)
        start = time.perf_counter_ns()
        cipher.encrypt(nonce, message, None)
        elapsed = time.perf_counter_ns() - start
        writer.writerow(("aead", algorithm, "encrypt", message_bytes, run, elapsed))
    print(f"Completed {algorithm} encrypt {message_bytes} B: 101 runs", flush=True)

    timed_runs(writer, "aead", algorithm, "decrypt", message_bytes,
               lambda: cipher.decrypt(nonce_for_decrypt, ciphertext, None))


def run_all(writer):
    # Table 1: key establishment — every listed algorithm, exact spelling.
    for bits in (3072, 7680):
        benchmark_kem(writer, f"RSA-OAEP-{bits}",
                      lambda bits=bits: rsa_gen(bits),
                      rsa_encapsulate, rsa_decapsulate)

    for name, curve in (
        ("ECDH-P-256", ec.SECP256R1()),
        ("ECDH-P-384", ec.SECP384R1()),
        ("ECDH-P-521", ec.SECP521R1()),
    ):
        benchmark_kem(writer, name,
                      lambda curve=curve: ec_gen(curve),
                      lambda public, curve=curve: ec_encapsulate(public, curve),
                      lambda private, ct, curve=curve: ec_decapsulate(private, ct, curve))

    benchmark_kem(writer, "X25519", x25519_gen,
                  x25519_encapsulate, x25519_decapsulate)

    for name, cls in (
        ("ML-KEM-768", mlkem.MLKEM768PrivateKey),
        ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey),
    ):
        benchmark_kem(writer, name,
                      lambda cls=cls: (lambda p: (p, p.public_key()))(cls.generate()),
                      kem_public_encapsulate, kem_private_decapsulate)

    # Table 2: digital signatures — same random 1 KiB message for ALL cases.
    message = os.urandom(1024)
    for bits in (3072, 7680):
        benchmark_signature(writer, f"RSA-PSS-{bits}",
                            lambda bits=bits: rsa_gen(bits),
                            rsa_sign, rsa_verify, message)

    for name, curve, digest in (
        ("ECDSA-P-256", ec.SECP256R1(), hashes.SHA256),
        ("ECDSA-P-384", ec.SECP384R1(), hashes.SHA384),
        ("ECDSA-P-521", ec.SECP521R1(), hashes.SHA512),
    ):
        benchmark_signature(writer, name,
                            lambda curve=curve: ec_gen(curve),
                            lambda p, m, d=digest: ecdsa_sign(p, m, d),
                            lambda p, m, s, d=digest: ecdsa_verify(p, m, s, d),
                            message)

    benchmark_signature(writer, "Ed25519",
                        lambda: (lambda p: (p, p.public_key()))(
                            ed25519.Ed25519PrivateKey.generate()),
                        ordinary_sign, ordinary_verify, message)

    for name, cls in (
        ("ML-DSA-44", mldsa.MLDSA44PrivateKey),
        ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
        ("ML-DSA-87", mldsa.MLDSA87PrivateKey),
    ):
        benchmark_signature(writer, name,
                            lambda cls=cls: (lambda p: (p, p.public_key()))(
                                cls.generate()),
                            ordinary_sign, ordinary_verify, message)

    # Table 3: AEAD — all 16 algorithm-length combinations.
    for algorithm, cipher_class, key_bytes in (
        ("AES-128-GCM", AESGCM, 16),
        ("AES-256-GCM", AESGCM, 32),
        ("ChaCha20-Poly1305", ChaCha20Poly1305, 32),
        ("AES-256-GCM-SIV", AESGCMSIV, 32),
    ):
        for message_bytes in SIZES:
            benchmark_aead(writer, algorithm, cipher_class, key_bytes, message_bytes)


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python my_project.py results/run-1")
    if tuple(map(int, cryptography.__version__.split(".")[:1])) < (50,):
        sys.exit("cryptography >= 50 is required; run: python -m pip install -U 'cryptography>=50'")

    output_dir = Path(sys.argv[1])
    output_dir.mkdir(parents=True, exist_ok=True)
    write_environment_info(output_dir)
    raw_csv = output_dir / "raw.csv"
    temp_csv = output_dir / "raw.incomplete.csv"
    print(f"Starting complete benchmark. Temporary data: {temp_csv}", flush=True)
    with temp_csv.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(HEADER)
        run_all(writer)
    # Do not replace an earlier complete file with partial measurements.
    os.replace(temp_csv, raw_csv)
    print(f"SUCCESS: complete benchmark written to {raw_csv}", flush=True)
    print("Expected: 8,063 data rows + 1 header = 8,064 CSV lines")


if __name__ == "__main__":
    main()
