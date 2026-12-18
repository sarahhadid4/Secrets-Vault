#pragma once
#include "crypto.h"

#define NAME_LEN  64
#define VALUE_LEN 512

typedef struct { char name[NAME_LEN]; char value[VALUE_LEN]; } Entry;

typedef struct {
    Entry *items;          /* sorted by name, grows on demand */
    int    count, cap;
    ULONG  iters;
    BYTE   salt[SALT_LEN];
    BYTE   key[KEY_LEN];
} Vault;

BOOL vault_create(Vault *v, const char *password);
BOOL vault_open(Vault *v, const char *path, const char *password);
BOOL vault_save(const Vault *v, const char *path);
BOOL vault_rekey(Vault *v, const char *new_password);
int  vault_find(const Vault *v, const char *name);
BOOL vault_set(Vault *v, const char *name, const char *value);
BOOL vault_remove(Vault *v, const char *name);
void vault_wipe(Vault *v);