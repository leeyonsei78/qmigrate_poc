"""Legacy policy-enrollment signing service (synthetic fixture).

WARNING: Intentionally weak key generation for the CBOM scanner PoC.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def generate_enrollment_signing_key():
    """ECDSA signing key on the P-256 curve."""
    return ec.generate_private_key(ec.SECP256R1())


def sign_enrollment(payload: bytes, private_key) -> bytes:
    return private_key.sign(payload, ec.ECDSA(hashes.SHA256()))


def verify_enrollment(payload: bytes, signature: bytes, public_key) -> None:
    public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
