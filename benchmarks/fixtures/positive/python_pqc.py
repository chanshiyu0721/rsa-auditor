from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
import oqs

def encapsulation_key():
    return mlkem.MLKEM768PrivateKey.generate()

def postquantum_signer():
    return mldsa.MLDSA65PrivateKey.generate()

def stateless_signer():
    return oqs.Signature("SLH-DSA-PURE-SHA2-128f")
