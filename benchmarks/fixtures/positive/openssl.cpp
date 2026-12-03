#include <openssl/evp.h>

void actions() {
    EVP_PKEY_CTX_new_from_name(ctx, "ML-DSA-87", nullptr);
    EVP_PKEY_CTX_new_from_name(ctx, "SLH-DSA-SHA2-256s", nullptr);
}
