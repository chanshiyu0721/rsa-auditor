"""A test-only probe. This function is never executed by the scanner."""

from Crypto.PublicKey import RSA


def make_mock_key():
    return RSA.generate(1024)
