#include <stddef.h>
#include <openssl/aead.h>
#include <openssl/sha.h>

_Static_assert(sizeof(SHA256_CTX) == 112 && _Alignof(SHA256_CTX) == 4, "SHA256_CTX");
_Static_assert(sizeof(SHA512_CTX) == 208 && _Alignof(SHA512_CTX) == 8, "SHA512_CTX");
_Static_assert(sizeof(CRYPTO_IOVEC) == 24 && _Alignof(CRYPTO_IOVEC) == 8, "CRYPTO_IOVEC");
_Static_assert(offsetof(CRYPTO_IOVEC, in) == 8 && offsetof(CRYPTO_IOVEC, len) == 16, "IOVEC fields");
_Static_assert(sizeof(CRYPTO_IVEC) == 16 && offsetof(CRYPTO_IVEC, len) == 8, "CRYPTO_IVEC");
