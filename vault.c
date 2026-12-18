#define _CRT_SECURE_NO_WARNINGS
#include "vault.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC_V1[4] = {'S','M','V','1'};
static const char MAGIC_V2[4] = {'S','M','V','2'};
#define HDR_LEN (4 + 4 + SALT_LEN)      /* magic | iterations | salt */

/* ---- sorted array with binary search ---- */

static int lower_bound(const Vault *v, const char *name) {
    int lo = 0, hi = v->count;
    while (lo < hi) {
        int mid = lo + (hi - lo) / 2;
        if (strcmp(v->items[mid].name, name) < 0) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

int vault_find(const Vault *v, const char *name) {
    int i = lower_bound(v, name);
    return (i < v->count && strcmp(v->items[i].name, name) == 0) ? i : -1;
}

static int cmp_entry(const void *a, const void *b) {
    return strcmp(((const Entry *)a)->name, ((const Entry *)b)->name);
}

/* Doubles capacity. Allocates new, copies, WIPES the old buffer, then frees
   it (plain realloc could leave old secrets behind in freed memory). */
static BOOL grow(Vault *v) {
    if (v->count < v->cap) return TRUE;
    int ncap = v->cap ? v->cap * 2 : 16;
    Entry *n = (Entry *)calloc((size_t)ncap, sizeof(Entry));
    if (!n) return FALSE;
    if (v->items) {
        memcpy(n, v->items, (size_t)v->count * sizeof(Entry));
        SecureZeroMemory(v->items, (size_t)v->cap * sizeof(Entry));
        free(v->items);
    }
    v->items = n;
    v->cap = ncap;
    return TRUE;
}

BOOL vault_set(Vault *v, const char *name, const char *value) {
    int i = lower_bound(v, name);
    if (i >= v->count || strcmp(v->items[i].name, name) != 0) {
        if (!grow(v)) return FALSE;
        memmove(&v->items[i + 1], &v->items[i],
                (size_t)(v->count - i) * sizeof(Entry));
        v->count++;
    }
    memset(&v->items[i], 0, sizeof(Entry));
    strncpy(v->items[i].name, name, NAME_LEN - 1);
    strncpy(v->items[i].value, value, VALUE_LEN - 1);
    return TRUE;
}

BOOL vault_remove(Vault *v, const char *name) {
    int i = vault_find(v, name);
    if (i < 0) return FALSE;
    memmove(&v->items[i], &v->items[i + 1],
            (size_t)(v->count - i - 1) * sizeof(Entry));
    SecureZeroMemory(&v->items[v->count - 1], sizeof(Entry));
    v->count--;
    return TRUE;
}

void vault_wipe(Vault *v) {
    if (v->items) {
        SecureZeroMemory(v->items, (size_t)v->cap * sizeof(Entry));
        free(v->items);
    }
    SecureZeroMemory(v, sizeof *v);
}

/* ---- serialization: "#vault\n" then "name<TAB>value\n" per entry ---- */

static BOOL serialize(const Vault *v, BYTE **out, ULONG *len) {
    size_t cap = 16 + (size_t)v->count * (NAME_LEN + VALUE_LEN + 2);
    char *buf = (char *)malloc(cap);
    if (!buf) return FALSE;
    size_t n = (size_t)sprintf(buf, "#vault\n");
    for (int i = 0; i < v->count; i++)
        n += (size_t)sprintf(buf + n, "%s\t%s\n",
                             v->items[i].name, v->items[i].value);
    *out = (BYTE *)buf;
    *len = (ULONG)n;
    return TRUE;
}

static BOOL parse(Vault *v, char *text) {
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        if (line[0] == '#') continue;
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = '\0';
        if (!grow(v)) return FALSE;
        Entry *e = &v->items[v->count++];
        memset(e, 0, sizeof *e);
        strncpy(e->name, line, NAME_LEN - 1);
        strncpy(e->value, tab + 1, VALUE_LEN - 1);
    }
    if (v->count > 1)
        qsort(v->items, (size_t)v->count, sizeof(Entry), cmp_entry);
    return TRUE;
}

/* ---- create / rekey / save / open ---- */

BOOL vault_create(Vault *v, const char *password) {
    memset(v, 0, sizeof *v);
    v->iters = PBKDF2_ITERS;
    return crypto_random(v->salt, SALT_LEN) &&
           crypto_derive_key(password, v->salt, v->iters, v->key);
}

BOOL vault_rekey(Vault *v, const char *new_password) {
    BYTE salt[SALT_LEN], key[KEY_LEN];
    BOOL ok = crypto_random(salt, SALT_LEN) &&
              crypto_derive_key(new_password, salt, PBKDF2_ITERS, key);
    if (ok) {
        memcpy(v->salt, salt, SALT_LEN);
        memcpy(v->key, key, KEY_LEN);
        v->iters = PBKDF2_ITERS;
    }
    SecureZeroMemory(key, sizeof key);
    return ok;
}

BOOL vault_save(const Vault *v, const char *path) {
    BYTE *plain = NULL, *cipher = NULL;
    ULONG plen = 0;
    BYTE hdr[HDR_LEN], nonce[NONCE_LEN], tag[TAG_LEN];
    BOOL ok = FALSE;

    memcpy(hdr, MAGIC_V2, 4);
    memcpy(hdr + 4, &v->iters, 4);
    memcpy(hdr + 8, v->salt, SALT_LEN);

    if (!serialize(v, &plain, &plen)) return FALSE;
    cipher = (BYTE *)malloc(plen);

    /* fresh nonce every save; header is authenticated as AAD */
    if (cipher && crypto_random(nonce, NONCE_LEN) &&
        crypto_encrypt(v->key, nonce, hdr, HDR_LEN, plain, plen, cipher, tag)) {

        char tmp[MAX_PATH];
        snprintf(tmp, sizeof tmp, "%s.tmp", path);
        FILE *f = fopen(tmp, "wb");
        if (f) {
            ok = fwrite(hdr, 1, HDR_LEN, f) == HDR_LEN &&
                 fwrite(nonce, 1, NONCE_LEN, f) == NONCE_LEN &&
                 fwrite(tag, 1, TAG_LEN, f) == TAG_LEN &&
                 fwrite(&plen, 4, 1, f) == 1 &&
                 fwrite(cipher, 1, plen, f) == plen;
            ok = (fclose(f) == 0) && ok;
            if (ok) ok = MoveFileExA(tmp, path,
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
        }
    }
    if (plain) { SecureZeroMemory(plain, plen); free(plain); }
    free(cipher);
    return ok;
}

BOOL vault_open(Vault *v, const char *path, const char *password) {
    FILE *f = fopen(path, "rb");
    if (!f) return FALSE;

    BYTE hdr[HDR_LEN], nonce[NONCE_LEN], tag[TAG_LEN];
    ULONG iters = 0, clen = 0;
    BYTE *cipher = NULL, *plain = NULL;
    BOOL ok = FALSE, is_v2 = FALSE;

    memset(v, 0, sizeof *v);

    if (fread(hdr, 1, HDR_LEN, f) != HDR_LEN) goto done;
    if (memcmp(hdr, MAGIC_V2, 4) == 0) is_v2 = TRUE;
    else if (memcmp(hdr, MAGIC_V1, 4) != 0) goto done;   /* old format ok */

    memcpy(&iters, hdr + 4, 4);
    memcpy(v->salt, hdr + 8, SALT_LEN);

    if (fread(nonce, 1, NONCE_LEN, f) != NONCE_LEN) goto done;
    if (fread(tag, 1, TAG_LEN, f) != TAG_LEN) goto done;
    if (fread(&clen, 4, 1, f) != 1) goto done;
    if (clen == 0 || clen > (1u << 24)) goto done;       /* 16 MB sanity cap */
    if (iters < 10000 || iters > 10000000) goto done;

    cipher = (BYTE *)malloc(clen);
    plain  = (BYTE *)malloc((size_t)clen + 1);
    if (!cipher || !plain) goto done;
    if (fread(cipher, 1, clen, f) != clen) goto done;

    v->iters = iters;
    if (!crypto_derive_key(password, v->salt, iters, v->key)) goto done;
    if (!crypto_decrypt(v->key, nonce, is_v2 ? hdr : NULL,
                        is_v2 ? HDR_LEN : 0, cipher, clen, tag, plain))
        goto done;

    plain[clen] = '\0';
    ok = parse(v, (char *)plain);

done:
    fclose(f);
    if (plain) { SecureZeroMemory(plain, (size_t)clen + 1); free(plain); }
    free(cipher);
    if (!ok) vault_wipe(v);
    return ok;
}