
import csv
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import x25519, ec
from cryptography.hazmat.primitives import serialization


# ========== X25519 ==========

def x25519_keygen():
    private = x25519.X25519PrivateKey.generate()
    return private, private.public_key()


def x25519_encapsulate(public_key):
    ephemeral = x25519.X25519PrivateKey.generate()

    secret = ephemeral.exchange(public_key)

    ciphertext = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )

    return ciphertext, secret


def x25519_decapsulate(private_key, ciphertext):
    ephemeral_public = x25519.X25519PublicKey.from_public_bytes(
        ciphertext
    )
    return private_key.exchange(ephemeral_public)


# ========== ECDH-P-256 ==========

def ecdh_keygen():
    private = ec.generate_private_key(ec.SECP256R1())
    return private, private.public_key()


def ecdh_encapsulate(public_key):
    ephemeral = ec.generate_private_key(ec.SECP256R1())

    secret = ephemeral.exchange(ec.ECDH(), public_key)

    ciphertext = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

    return ciphertext, secret


def ecdh_decapsulate(private_key, ciphertext):
    ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(),
        ciphertext
    )

    return private_key.exchange(ec.ECDH(), ephemeral_public)


# ========== ECDH-P-384 ==========

def ecdh_p384_keygen():
    private = ec.generate_private_key(ec.SECP384R1())
    return private, private.public_key()


def ecdh_p384_encapsulate(public_key):
    ephemeral = ec.generate_private_key(ec.SECP384R1())

    secret = ephemeral.exchange(ec.ECDH(), public_key)

    ciphertext = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

    return ciphertext, secret


def ecdh_p384_decapsulate(private_key, ciphertext):
    ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP384R1(),
        ciphertext
    )

    return private_key.exchange(ec.ECDH(), ephemeral_public)


# ========== ECDH-P-521 ==========

def ecdh_p521_keygen():
    private = ec.generate_private_key(ec.SECP521R1())
    return private, private.public_key()


def ecdh_p521_encapsulate(public_key):
    ephemeral = ec.generate_private_key(ec.SECP521R1())

    secret = ephemeral.exchange(ec.ECDH(), public_key)

    ciphertext = ephemeral.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint
    )

    return ciphertext, secret


def ecdh_p521_decapsulate(private_key, ciphertext):
    ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP521R1(),
        ciphertext
    )

    return private_key.exchange(ec.ECDH(), ephemeral_public)


# ========== BENCHMARK ==========

def benchmark(algorithm, operation, action, writer):
    for run in range(101):
        start = time.perf_counter_ns()
        action()
        end = time.perf_counter_ns()

        writer.writerow([
            "kem",
            algorithm,
            operation,
            0,
            run,
            end - start
        ])

    print(f"Completed {algorithm} {operation}: 101 runs")


# ========== MAIN ==========

def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python my_project.py results/run-1")

    output_dir = Path(sys.argv[1])
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_path = output_dir / "raw.csv"

    # X25519 setup
    x_private, x_public = x25519_keygen()
    x_ciphertext, x_secret = x25519_encapsulate(x_public)

    assert x_secret == x25519_decapsulate(
        x_private, x_ciphertext
    )

    # ECDH-P-256 setup
    e_private, e_public = ecdh_keygen()
    e_ciphertext, e_secret = ecdh_encapsulate(e_public)

    assert e_secret == ecdh_decapsulate(
        e_private, e_ciphertext
    )

    # ECDH-P-384 setup
    p384_private, p384_public = ecdh_p384_keygen()

    p384_ciphertext, p384_secret = ecdh_p384_encapsulate(
        p384_public
    )

    assert p384_secret == ecdh_p384_decapsulate(
        p384_private, p384_ciphertext
    )


    # ECDH-P-521 setup
    p521_private, p521_public = ecdh_p521_keygen()

    p521_ciphertext, p521_secret = ecdh_p521_encapsulate(
        p521_public
    )

    assert p521_secret == ecdh_p521_decapsulate(
        p521_private, p521_ciphertext
    )


    print("All four shared secrets verified successfully!")

    with csv_path.open("w", newline="") as file:
        writer = csv.writer(file)

        writer.writerow([
            "part", "algorithm", "operation",
            "message_bytes", "run", "nanoseconds"
        ])

        # X25519
        benchmark("X25519", "keygen", x25519_keygen, writer)

        benchmark(
            "X25519", "encapsulate",
            lambda: x25519_encapsulate(x_public),
            writer
        )

        benchmark(
            "X25519", "decapsulate",
            lambda: x25519_decapsulate(x_private, x_ciphertext),
            writer
        )

        # ECDH-P-256
        benchmark("ECDH-P-256", "keygen", ecdh_keygen, writer)

        benchmark(
            "ECDH-P-256", "encapsulate",
            lambda: ecdh_encapsulate(e_public),
            writer
        )

        benchmark(
            "ECDH-P-256", "decapsulate",
            lambda: ecdh_decapsulate(e_private, e_ciphertext),
            writer
        )

        # ECDH-P-384
        benchmark(
            "ECDH-P-384", "keygen",
            ecdh_p384_keygen, writer
        )

        benchmark(
            "ECDH-P-384", "encapsulate",
            lambda: ecdh_p384_encapsulate(p384_public),
            writer
        )

        benchmark(
            "ECDH-P-384", "decapsulate",
            lambda: ecdh_p384_decapsulate(
                p384_private, p384_ciphertext
            ),
            writer
        )

        # ECDH-P-521
        benchmark(
            "ECDH-P-521", "keygen",
            ecdh_p521_keygen, writer
        )

        benchmark(
            "ECDH-P-521", "encapsulate",
            lambda: ecdh_p521_encapsulate(p521_public),
            writer
        )

        benchmark(
            "ECDH-P-521", "decapsulate",
            lambda: ecdh_p521_decapsulate(
                p521_private, p521_ciphertext
            ),
            writer
        )


    print(f"Results saved to {csv_path}")


if __name__ == "__main__":
    main()
