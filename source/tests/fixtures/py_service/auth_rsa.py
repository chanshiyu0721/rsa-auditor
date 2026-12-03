"""Static fixture for an internal authentication service."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def service_signature(message):
    signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return signing_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
