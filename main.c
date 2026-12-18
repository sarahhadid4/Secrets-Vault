#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "vault.h"
#include "algo.h"

#define IDLE_LOCK_SECONDS 300     /* set to 10 temporarily to test auto-lock */
#define CLIP_SECONDS      15
#define DEFAULT_GEN_LEN   20

/* Entry point defined in gui.c */
int run_gui(void);

static Vault g_vault;
static volatile ULONGLONG g_last_activity;
static DWORD g_clip_seq;
static BOOL  g_eof;

/* ================= console helpers ================= */

static void get_vault_path(char *out, size_t n) {
    char dir[MAX_PATH];
    DWORD r = GetEnvironmentVariableA("APPDATA", dir, sizeof dir);
    if (r == 0 || r >= sizeof dir) {
        strcpy(dir, ".");
    } else {
        strcat(dir, "\\SecretsVault");
        CreateDirectoryA(dir, NULL);
    }
    snprintf(out, n, "%s\\vault.dat", dir);
}

static void read_line(const char *prompt, char *buf, size_t n) {
    printf("%s", prompt); fflush(stdout);
    if (!fgets(buf, (int)n, stdin)) {
        buf[0] = '\0';
        g_eof = TRUE;
    } else if (!strchr(buf, '\n')) {            /* line too long: drain rest */
        int c;
        while ((c = getchar()) != '\n' && c != EOF) {}
    }
    buf[strcspn(buf, "\r\n")] = '\0';
    g_last_activity = GetTickCount64();
}

static void read_hidden(const char *prompt, char *buf, size_t n) {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    GetConsoleMode(h, &mode);
    SetConsoleMode(h, mode & ~ENABLE_ECHO_INPUT);
    read_line(prompt, buf, n);
    SetConsoleMode(h, mode);
    printf("\n");
}

static BOOL contains_ci(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    if (!nl) return TRUE;
    for (; *hay; hay++)
        if (_strnicmp(hay, needle, nl) == 0) return TRUE;
    return FALSE;
}

/* ================= clipboard with auto-clear ================= */

static void clip_flag(const char *fmt_name) {      /* keep out of Win+V history */
    UINT f = RegisterClipboardFormatA(fmt_name);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, sizeof(DWORD));
    if (!h) return;
    DWORD *p = (DWORD *)GlobalLock(h);
    if (!p) { GlobalFree(h); return; }
    *p = 0;
    GlobalUnlock(h);
    if (!SetClipboardData(f, h)) GlobalFree(h);
}

static BOOL clip_copy(const char *text) {
    size_t n = strlen(text) + 1;
    BOOL ok = FALSE;
    if (!OpenClipboard(NULL)) return FALSE;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, n);
    if (h) {
        char *p = (char *)GlobalLock(h);
        if (p) {
            memcpy(p, text, n);
            GlobalUnlock(h);
            ok = SetClipboardData(CF_TEXT, h) != NULL;
        }
        if (!ok) GlobalFree(h);
    }
    if (ok) {
        clip_flag("CanIncludeInClipboardHistory");
        clip_flag("CanUploadToCloudClipboard");
    }
    CloseClipboard();
    if (ok) g_clip_seq = GetClipboardSequenceNumber();
    return ok;
}

/* Clears the clipboard only if it still holds OUR data. */
static void clip_clear_if_seq(DWORD seq) {
    if (seq && GetClipboardSequenceNumber() == seq && OpenClipboard(NULL)) {
        EmptyClipboard();
        CloseClipboard();
    }
}

static DWORD WINAPI clip_timer(LPVOID p) {
    DWORD seq = (DWORD)(ULONG_PTR)p;
    Sleep(CLIP_SECONDS * 1000);
    clip_clear_if_seq(seq);
    return 0;
}

static void copy_secret(const char *text) {
    if (clip_copy(text)) {
        HANDLE t = CreateThread(NULL, 0, clip_timer,
                                (LPVOID)(ULONG_PTR)g_clip_seq, 0, NULL);
        if (t) CloseHandle(t);
        printf("Copied to clipboard. It will be cleared in %d seconds.\n",
               CLIP_SECONDS);
    } else {
        printf("Could not access the clipboard.\n");
    }
}

/* ================= auto-lock watchdog ================= */

static DWORD WINAPI watchdog(LPVOID unused) {
    (void)unused;
    for (;;) {
        Sleep(1000);
        if (GetTickCount64() - g_last_activity >
            (ULONGLONG)IDLE_LOCK_SECONDS * 1000ULL) {
            clip_clear_if_seq(g_clip_seq);
            vault_wipe(&g_vault);
            printf("\nAuto-locked after %d seconds of inactivity.\n",
                   IDLE_LOCK_SECONDS);
            fflush(stdout);
            ExitProcess(0);
        }
    }
}

/* ================= password generator ================= */

static BOOL gen_password(char *out, int len) {
    static const char set[] =
        "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+";
    int n = (int)(sizeof set - 1);
    int limit = 256 - (256 % n);          /* rejection sampling: no bias */
    int i = 0;
    while (i < len) {
        BYTE b;
        if (!crypto_random(&b, 1)) return FALSE;
        if (b < limit) out[i++] = set[b % n];
    }
    out[len] = '\0';
    return TRUE;
}

/* ================= commands ================= */

static BOOL valid_name(const char *s) {
    return s[0] && s[0] != '#' && !strchr(s, '\t') && strlen(s) < NAME_LEN;
}

static const char *ask_name(char *arg, char *buf, size_t n) {
    if (*arg) return arg;
    read_line("Name: ", buf, n);
    return buf;
}

/* Suggest the closest saved entry when a name is mistyped. */
static void suggest_entry(const char *typed) {
    int i = algo_closest_name(&g_vault, typed);
    if (i >= 0)
        printf("Did you mean '%s'?\n", g_vault.items[i].name);
}

static void cmd_list(const char *filter) {
    int shown = 0;
    for (int i = 0; i < g_vault.count; i++) {
        if (contains_ci(g_vault.items[i].name, filter)) {
            printf("  - %s\n", g_vault.items[i].name);
            shown++;
        }
    }
    printf("(%d of %d entries)\n", shown, g_vault.count);
    if (shown == 0 && filter[0]) suggest_entry(filter);
}

static void cmd_add(char *arg, const char *path) {
    char nbuf[256], value[VALUE_LEN + 8];
    const char *name = ask_name(arg, nbuf, sizeof nbuf);
    if (!valid_name(name)) {
        printf("Invalid name (empty, starts with #, contains a tab, or too long).\n");
        return;
    }
    read_hidden("Secret: ", value, sizeof value);
    if (!value[0] || strchr(value, '\t') || strlen(value) >= VALUE_LEN) {
        printf("Invalid secret (empty, contains a tab, or too long).\n");
    } else {
        BOOL existed = vault_find(&g_vault, name) >= 0;
        if (vault_set(&g_vault, name, value) && vault_save(&g_vault, path)) {
            printf(existed ? "Updated existing entry.\n" : "Saved.\n");
            printf("Password strength estimate: %s (%.1f bits).\n",
                   algo_strength_label(algo_password_bits(value)),
                   algo_password_bits(value));
        }
        else
            printf("Failed to save.\n");
    }
    SecureZeroMemory(value, sizeof value);
}

static void cmd_modify(char *arg, const char *path) {
    char nbuf[256], v1[VALUE_LEN + 8], v2[VALUE_LEN + 8], old[VALUE_LEN];
    const char *name = ask_name(arg, nbuf, sizeof nbuf);

    int i = vault_find(&g_vault, name);
    if (i < 0) {
        printf("No entry named '%s'. Use 'add' to create a new one.\n", name);
        suggest_entry(name);
        return;
    }

    printf("Modifying '%s'. Its current secret will be replaced.\n", name);
    read_hidden("New secret: ", v1, sizeof v1);
    read_hidden("Repeat new secret: ", v2, sizeof v2);

    if (!v1[0] || strchr(v1, '\t') || strlen(v1) >= VALUE_LEN) {
        printf("Invalid secret (empty, contains a tab, or too long). Nothing changed.\n");
    } else if (strcmp(v1, v2) != 0) {
        printf("The two secrets differ. Nothing changed.\n");
    } else {
        memcpy(old, g_vault.items[i].value, VALUE_LEN);
        if (vault_set(&g_vault, name, v1) && vault_save(&g_vault, path)) {
            printf("Updated '%s'.\n", name);
            printf("Password strength estimate: %s (%.1f bits).\n",
                   algo_strength_label(algo_password_bits(v1)),
                   algo_password_bits(v1));
        } else {
            vault_set(&g_vault, name, old);
            printf("Failed to save. The old secret was kept.\n");
        }
        SecureZeroMemory(old, sizeof old);
    }
    SecureZeroMemory(v1, sizeof v1);
    SecureZeroMemory(v2, sizeof v2);
}

static void cmd_get(char *arg, BOOL to_clipboard) {
    char nbuf[256];
    const char *name = ask_name(arg, nbuf, sizeof nbuf);
    int i = vault_find(&g_vault, name);
    if (i < 0) { printf("Not found.\n"); suggest_entry(name); return; }
    if (to_clipboard) copy_secret(g_vault.items[i].value);
    else printf("%s\n", g_vault.items[i].value);
}

static void cmd_del(char *arg, const char *path) {
    char nbuf[256], ans[8];
    const char *name = ask_name(arg, nbuf, sizeof nbuf);
    if (vault_find(&g_vault, name) < 0) { printf("Not found.\n"); suggest_entry(name); return; }
    read_line("Delete this entry? (y/n): ", ans, sizeof ans);
    if (ans[0] != 'y' && ans[0] != 'Y') { printf("Cancelled.\n"); return; }
    if (vault_remove(&g_vault, name) && vault_save(&g_vault, path))
        printf("Deleted.\n");
    else
        printf("Failed.\n");
}

static void cmd_gen(char *arg, const char *path) {
    char nbuf[256], lenbuf[16], pw[VALUE_LEN];
    const char *name = ask_name(arg, nbuf, sizeof nbuf);
    if (!valid_name(name)) { printf("Invalid name.\n"); return; }
    read_line("Length [20]: ", lenbuf, sizeof lenbuf);
    int len = lenbuf[0] ? atoi(lenbuf) : DEFAULT_GEN_LEN;
    if (len < 8 || len > 128) { printf("Length must be 8 to 128.\n"); return; }
    if (gen_password(pw, len) &&
        vault_set(&g_vault, name, pw) && vault_save(&g_vault, path)) {
        printf("Generated and saved. Password strength: %s (%.1f bits). ",
               algo_strength_label(algo_password_bits(pw)),
               algo_password_bits(pw));
        copy_secret(pw);
    } else {
        printf("Failed.\n");
    }
    SecureZeroMemory(pw, sizeof pw);
}

static BOOL ask_new_password(char *out, size_t n) {
    char p2[128];
    read_hidden("New master password: ", out, n);
    read_hidden("Repeat new password:  ", p2, sizeof p2);
    BOOL ok = strcmp(out, p2) == 0 && strlen(out) >= 8;
    SecureZeroMemory(p2, sizeof p2);
    if (!ok) printf("Passwords differ or are shorter than 8 characters.\n");
    else printf("Master password strength estimate: %s (%.1f bits).\n",
                algo_strength_label(algo_password_bits(out)),
                algo_password_bits(out));
    return ok;
}

static void cmd_passwd(const char *path) {
    char cur[128], np[128];
    Vault check;
    memset(&check, 0, sizeof check);
    read_hidden("Current master password: ", cur, sizeof cur);
    BOOL ok = vault_open(&check, path, cur);     /* re-verify identity */
    vault_wipe(&check);
    SecureZeroMemory(cur, sizeof cur);
    if (!ok) { printf("Wrong password.\n"); return; }

    if (ask_new_password(np, sizeof np)) {
        if (vault_rekey(&g_vault, np) && vault_save(&g_vault, path))
            printf("Master password changed (new salt, %d iterations).\n",
                   PBKDF2_ITERS);
        else
            printf("Failed to change password.\n");
    }
    SecureZeroMemory(np, sizeof np);
}

static void print_help(void) {
    printf("  list [filter]   show entry names (optional filter)\n"
           "  add [name]      adds a secret\n"
           "  get [name]      print a secret on screen\n"
           "  modify [name]   change the secret of an existing entry\n"
           "  copy [name]     copy a secret to clipboard (auto-clears)\n"
           "  gen [name]      generate a random password, save and copy it\n"
           "  del [name]      delete an entry\n"
           "  passwd          change the master password\n"
           "  gui             open the graphical interface\n"
           "  help            show this list\n"
           "  quit            lock and exit\n");
}

/* ================= startup ================= */

static BOOL first_run_setup(const char *path) {
    char p1[128];
    printf("No vault found. Creating a new one.\n");
    if (!ask_new_password(p1, sizeof p1)) return FALSE;
    BOOL ok = vault_create(&g_vault, p1) && vault_save(&g_vault, path);
    SecureZeroMemory(p1, sizeof p1);
    return ok;
}

static BOOL unlock(const char *path) {
    char pw[128];
    for (int attempt = 1; attempt <= 3 && !g_eof; attempt++) {
        read_hidden("Master password: ", pw, sizeof pw);
        BOOL ok = vault_open(&g_vault, path, pw);
        SecureZeroMemory(pw, sizeof pw);
        if (ok) return TRUE;
        printf("Wrong password or corrupted vault (%d/3).\n", attempt);
        Sleep(1000 * attempt);                   /* 1s, 2s, 3s back-off */
    }
    return FALSE;
}

static int start_gui(void) {
    HWND console = GetConsoleWindow();
    if (console) ShowWindow(console, SW_HIDE);
    int rc = run_gui();
    if (console) ShowWindow(console, SW_SHOW);
    return rc;
}

int main(int argc, char **argv) {
    /* Pass --gui or -g to launch the GUI directly */
    if (argc > 1 && (!_stricmp(argv[1], "--gui") || !_stricmp(argv[1], "-g"))) {
        return start_gui();
    }

    char path[MAX_PATH];
    get_vault_path(path, sizeof path);
    VirtualLock(&g_vault, sizeof g_vault);       /* keep key out of page file */

    BOOL exists = GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
    if (!(exists ? unlock(path) : first_run_setup(path))) return 1;

    g_last_activity = GetTickCount64();
    HANDLE wd = CreateThread(NULL, 0, watchdog, NULL, 0, NULL);
    if (wd) CloseHandle(wd);

    printf("Vault unlocked (%d entries). Type 'help' for commands (or 'gui' for GUI).\n",
           g_vault.count);

    char line[256];
    BOOL open_gui = FALSE;
    for (;;) {
        read_line("> ", line, sizeof line);
        if (g_eof) break;

        char *cmd = line, *arg;
        char *sp = strchr(line, ' ');
        if (sp) { *sp++ = '\0'; while (*sp == ' ') sp++; arg = sp; }
        else arg = line + strlen(line);

        if (!*cmd) continue;
        if      (!_stricmp(cmd, "list"))   cmd_list(arg);
        else if (!_stricmp(cmd, "add"))    cmd_add(arg, path);
        else if (!_stricmp(cmd, "modify") ||
                 !_stricmp(cmd, "edit"))   cmd_modify(arg, path);
        else if (!_stricmp(cmd, "get"))    cmd_get(arg, FALSE);
        else if (!_stricmp(cmd, "copy"))   cmd_get(arg, TRUE);
        else if (!_stricmp(cmd, "gen"))    cmd_gen(arg, path);
        else if (!_stricmp(cmd, "del"))    cmd_del(arg, path);
        else if (!_stricmp(cmd, "passwd")) cmd_passwd(path);
        else if (!_stricmp(cmd, "gui"))    { open_gui = TRUE; break; }
        else if (!_stricmp(cmd, "help"))   print_help();
        else if (!_stricmp(cmd, "quit") || !_stricmp(cmd, "exit") ||
                 !_stricmp(cmd, "lock"))   break;
        else printf("Unknown command. Type 'help'.\n");
    }

    clip_clear_if_seq(g_clip_seq);
    vault_wipe(&g_vault);

    if (open_gui) {
        return start_gui();
    }
    return 0;
}