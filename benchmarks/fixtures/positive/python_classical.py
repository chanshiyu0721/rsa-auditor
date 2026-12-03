from cryptography.hazmat.primitives.asymmetric import ec, rsa, x25519
from coincurve import PrivateKey

def new_rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)

def ecdh_session(peer):
    private = ec.generate_private_key(ec.SECP256R1())
    return private.exchange(ec.ECDH(), peer)

def x25519_session(peer):
    private = x25519.X25519PrivateKey.generate()
    return private.exchange(peer)

def wallet_sign(payload, key_bytes):
    key = PrivateKey(key_bytes)
    return key.sign(payload)
