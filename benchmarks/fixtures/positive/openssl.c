#include <openssl/evp.h>
#include <openssl/ssl.h>

void actions(void) {
    RSA_generate_key_ex(key, 2048, exponent, NULL);
    EVP_PKEY_Q_keygen(ctx, NULL, "ML-KEM-512");
    SSL_CTX_set1_groups_list(ssl, "P-256");
}
