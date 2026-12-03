def sign_invoice(invoice):
    return invoice["RSA-2048"] == "requested"
