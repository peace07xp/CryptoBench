
import csv
import sys
import time
from pathlib import Path
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding

from cryptography.hazmat.primitives.asymmetric import x25519, ec, mlkem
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


# ========== ML-KEM-768 ==========

def mlkem768_keygen():
    private = mlkem.MLKEM768PrivateKey.generate()
    return private, private.public_key()


def mlkem768_encapsulate(public_key):
    shared_secret, ciphertext = public_key.encapsulate()
    return ciphertext, shared_secret


def mlkem768_decapsulate(private_key, ciphertext):
    return private_key.decapsulate(ciphertext)

# ========== ML-KEM-1024 ==========

def mlkem1024_keygen():
    private = mlkem.MLKEM1024PrivateKey.generate()
    return private, private.public_key()


def mlkem1024_encapsulate(public_key):
    shared_secret, ciphertext = public_key.encapsulate()
    return ciphertext, shared_secret


def mlkem1024_decapsulate(private_key, ciphertext):
    return private_key.decapsulate(ciphertext)
    

# ========== RSA-OAEP-3072 ==========

def rsa3072_keygen():
    private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )
    return private, private.public_key()


def rsa3072_encapsulate(public_key):
    secret = os.urandom(32)

    ciphertext = public_key.encrypt(
        secret,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return ciphertext, secret


def rsa3072_decapsulate(private_key, ciphertext):
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

# ========== RSA-OAEP-7680 ==========

def rsa7680_keygen():
    private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=7680
    )
    return private, private.public_key()


def rsa7680_encapsulate(public_key):
    secret = os.urandom(32)

    ciphertext = public_key.encrypt(
        secret,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return ciphertext, secret


def rsa7680_decapsulate(private_key, ciphertext):
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

# ========== RSA-PSS-3072 ==========

def rsa_pss3072_keygen():
    private = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )
    return private, private.public_key()


def rsa_pss3072_sign(private_key, message):
    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=hashes.SHA256().digest_size
        ),
        hashes.SHA256()
    )


def rsa_pss3072_verify(public_key, message, signature):
    public_key.verify(
        signature,
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=hashes.SHA256().digest_size
        ),
        hashes.SHA256()
    )

# ========== BENCHMARK ==========


def benchmark(algorithm, operation, action, writer,
              runs=101, part="kem"):

    for run in range(runs):
        start = time.perf_counter_ns()
        action()
        end = time.perf_counter_ns()

        writer.writerow([
            part,
            algorithm,
            operation,
            0,
            run,
            end - start
        ])

    print(f"Completed {algorithm} {operation}: {runs} runs")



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


    # ML-KEM-768 setup
    mlkem_private, mlkem_public = mlkem768_keygen()

    mlkem_ciphertext, mlkem_secret = mlkem768_encapsulate(
        mlkem_public
    )

    assert mlkem_secret == mlkem768_decapsulate(
        mlkem_private, mlkem_ciphertext
    )

    # ML-KEM-1024 setup
    mlkem1024_private, mlkem1024_public = mlkem1024_keygen()

    mlkem1024_ciphertext, mlkem1024_secret = mlkem1024_encapsulate(
        mlkem1024_public
    )

    assert mlkem1024_secret == mlkem1024_decapsulate(
        mlkem1024_private, mlkem1024_ciphertext
    )

    # RSA-OAEP-3072 setup
    rsa3072_private, rsa3072_public = rsa3072_keygen()

    rsa3072_ciphertext, rsa3072_secret = rsa3072_encapsulate(
        rsa3072_public
    )

    assert rsa3072_secret == rsa3072_decapsulate(
        rsa3072_private, rsa3072_ciphertext
    )

    # RSA-OAEP-7680 setup
    rsa7680_private, rsa7680_public = rsa7680_keygen()

    rsa7680_ciphertext, rsa7680_secret = rsa7680_encapsulate(
        rsa7680_public
    )

    assert rsa7680_secret == rsa7680_decapsulate(
        rsa7680_private, rsa7680_ciphertext
    )

    print("All eight shared secrets verified successfully!")


    # Digital signatures: shared 1 KiB message
    signature_message = os.urandom(1024)

    # RSA-PSS-3072 setup
    pss3072_private, pss3072_public = rsa_pss3072_keygen()

    pss3072_signature = rsa_pss3072_sign(
        pss3072_private, signature_message
    )

    rsa_pss3072_verify(
        pss3072_public,
        signature_message,
        pss3072_signature
    )

    print("RSA-PSS-3072 signature verified successfully!")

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

        # ML-KEM-768
        benchmark(
            "ML-KEM-768", "keygen",
            mlkem768_keygen, writer
        )

        benchmark(
            "ML-KEM-768", "encapsulate",
            lambda: mlkem768_encapsulate(mlkem_public),
            writer
        )

        benchmark(
            "ML-KEM-768", "decapsulate",
            lambda: mlkem768_decapsulate(
                mlkem_private, mlkem_ciphertext
            ),
            writer
        )


        # ML-KEM-1024
        benchmark(
            "ML-KEM-1024", "keygen",
            mlkem1024_keygen, writer
        )

        benchmark(
            "ML-KEM-1024", "encapsulate",
            lambda: mlkem1024_encapsulate(mlkem1024_public),
            writer
        )

        benchmark(
            "ML-KEM-1024", "decapsulate",
            lambda: mlkem1024_decapsulate(
                mlkem1024_private, mlkem1024_ciphertext
            ),
            writer
        )

        # RSA-OAEP-3072
        benchmark(
            "RSA-OAEP-3072", "keygen",
            rsa3072_keygen, writer,
            runs=21
        )

        benchmark(
            "RSA-OAEP-3072", "encapsulate",
            lambda: rsa3072_encapsulate(rsa3072_public),
            writer
        )

        benchmark(
            "RSA-OAEP-3072", "decapsulate",
            lambda: rsa3072_decapsulate(
                rsa3072_private, rsa3072_ciphertext
            ),
            writer
        )

        # RSA-OAEP-7680
        benchmark(
            "RSA-OAEP-7680", "keygen",
            rsa7680_keygen, writer,
            runs=21
        )

        benchmark(
            "RSA-OAEP-7680", "encapsulate",
            lambda: rsa7680_encapsulate(rsa7680_public),
            writer
        )

        benchmark(
            "RSA-OAEP-7680", "decapsulate",
            lambda: rsa7680_decapsulate(
                rsa7680_private, rsa7680_ciphertext
            ),
            writer
        )

        # RSA-PSS-3072
        benchmark(
            "RSA-PSS-3072", "keygen",
            rsa_pss3072_keygen, writer,
            runs=21, part="signature"
        )

        benchmark(
            "RSA-PSS-3072", "sign",
            lambda: rsa_pss3072_sign(
                pss3072_private, signature_message
            ),
            writer, part="signature"
        )

        benchmark(
            "RSA-PSS-3072", "verify",
            lambda: rsa_pss3072_verify(
                pss3072_public,
                signature_message,
                pss3072_signature
            ),
            writer, part="signature"
        )


    print(f"Results saved to {csv_path}")


if __name__ == "__main__":
    main()
