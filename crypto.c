#define _CRT_SECURE_NO_WARNINGS
#include "crypto.h"
#include <bcrypt.h>
#include <string.h>

#define NT_OK(s) ((s) >= 0)

BOOL crypto_random(BYTE *buf, ULONG len) {
    return NT_OK(BCryptGenRandom(NULL, buf, len,
                                 BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

BOOL crypto_derive_key(const char *password, const BYTE *salt,
                       ULONG iters, BYTE *key_out) {
    BCRYPT_ALG_HANDLE hAlg = NULL;
    if (!NT_OK(BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM,
                                           NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        return FALSE;
    BOOL ok = NT_OK(BCryptDeriveKeyPBKDF2(
        hAlg, (PUCHAR)password, (ULONG)strlen(password),
        (PUCHAR)salt, SALT_LEN, iters, key_out, KEY_LEN, 0));
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

static BOOL open_gcm(const BYTE *key, BCRYPT_ALG_HANDLE *hAlg,
                     BCRYPT_KEY_HANDLE *hKey) {
    *hAlg = NULL; *hKey = NULL;
    if (!NT_OK(BCryptOpenAlgorithmProvider(hAlg, BCRYPT_AES_ALGORITHM, NULL, 0)))
        return FALSE;
    if (!NT_OK(BCryptSetProperty(*hAlg, BCRYPT_CHAINING_MODE,
                                 (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                 sizeof(BCRYPT_CHAIN_MODE_GCM), 0)) ||
        !NT_OK(BCryptGenerateSymmetricKey(*hAlg, hKey, NULL, 0,
                                          (PUCHAR)key, KEY_LEN, 0))) {
        BCryptCloseAlgorithmProvider(*hAlg, 0);
        *hAlg = NULL;
        return FALSE;
    }
    return TRUE;
}

BOOL crypto_encrypt(const BYTE *key, const BYTE *nonce,
                    const BYTE *aad, ULONG aadlen,
                    const BYTE *plain, ULONG plen,
                    BYTE *cipher, BYTE *tag) {
    BCRYPT_ALG_HANDLE hAlg; BCRYPT_KEY_HANDLE hKey;
    if (!open_gcm(key, &hAlg, &hKey)) return FALSE;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce    = (PUCHAR)nonce; info.cbNonce    = NONCE_LEN;
    info.pbTag      = tag;           info.cbTag      = TAG_LEN;
    info.pbAuthData = (PUCHAR)aad;   info.cbAuthData = aadlen;

    ULONG written = 0;
    BOOL ok = NT_OK(BCryptEncrypt(hKey, (PUCHAR)plain, plen, &info,
                                  NULL, 0, cipher, plen, &written, 0));
    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}

BOOL crypto_decrypt(const BYTE *key, const BYTE *nonce,
                    const BYTE *aad, ULONG aadlen,
                    const BYTE *cipher, ULONG clen,
                    const BYTE *tag, BYTE *plain) {
    BCRYPT_ALG_HANDLE hAlg; BCRYPT_KEY_HANDLE hKey;
    if (!open_gcm(key, &hAlg, &hKey)) return FALSE;

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce    = (PUCHAR)nonce; info.cbNonce    = NONCE_LEN;
    info.pbTag      = (PUCHAR)tag;   info.cbTag      = TAG_LEN;
    info.pbAuthData = (PUCHAR)aad;   info.cbAuthData = aadlen;

    ULONG written = 0;
    BOOL ok = NT_OK(BCryptDecrypt(hKey, (PUCHAR)cipher, clen, &info,
                                  NULL, 0, plain, clen, &written, 0));
    BCryptDestroyKey(hKey);
    BCryptCloseAlgorithmProvider(hAlg, 0);
    return ok;
}