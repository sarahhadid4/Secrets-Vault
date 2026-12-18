#pragma once
#include <windows.h>

#define SALT_LEN    16
#define KEY_LEN     32
#define NONCE_LEN   12
#define TAG_LEN     16
#define PBKDF2_ITERS 600000

BOOL crypto_random(BYTE *buf, ULONG len);
BOOL crypto_derive_key(const char *password, const BYTE *salt,
                       ULONG iters, BYTE *key_out);
BOOL crypto_encrypt(const BYTE *key, const BYTE *nonce,
                    const BYTE *aad, ULONG aadlen,
                    const BYTE *plain, ULONG plen,
                    BYTE *cipher, BYTE *tag);
BOOL crypto_decrypt(const BYTE *key, const BYTE *nonce,
                    const BYTE *aad, ULONG aadlen,
                    const BYTE *cipher, ULONG clen,
                    const BYTE *tag, BYTE *plain);