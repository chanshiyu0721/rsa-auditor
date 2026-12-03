#include <openssl/ssl.h>
#include <openssl/rsa.h>

void applyLegacyTlsPolicy(SSL_CTX *context, RSA *key, BIGNUM *exponent) {
    RSA_generate_key_ex(key, 2048, exponent, nullptr);
    SSL_CTX_set1_curves_list(context, "P-256");
}
