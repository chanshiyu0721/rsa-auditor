"""Static fixture for a wallet transaction signing contract."""

from cryptography.hazmat.primitives.asymmetric import ec


def create_wallet_transaction_key():
    # Synthetic hex marker used only to verify redaction.
    demo_signing_material = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    return ec.generate_private_key(ec.SECP256K1())
