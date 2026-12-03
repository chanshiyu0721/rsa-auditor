def book_invoice(commerce, payload):
    return commerce.sign_rsa(payload)
