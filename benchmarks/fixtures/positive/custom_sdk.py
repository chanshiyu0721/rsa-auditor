import corp_crypto

def signed_invoice(document):
    return corp_crypto.sign_rsa(document)
