package benchmark

import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/mlkem"
    "crypto/rsa"
    "crypto/tls"
)

func keys() {
    rsa.GenerateKey(reader, 2048)
    rsa.SignPKCS1v15(reader, key, digest, payload)
    ecdsa.GenerateKey(elliptic.P256(), reader)
    mlkem.GenerateKey1024()
}

var legacyTLS = tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}
