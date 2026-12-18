/*
 * gui.c - Win32 graphical front end for the Secrets Vault.
 * Separate translation unit called by main.c via run_gui().
 */
#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <windows.h>
#include <commctrl.h>
#include "vault.h"
#include "algo.h"

#define IDLE_LOCK_SECONDS 300      /* set to 10 temporarily to test auto-lock */
#define CLIP_SECONDS      15
#define DEFAULT_GEN_LEN   20
#define DLG_BUF           (VALUE_LEN + 8)

#define TIMER_IDLE 1
#define TIMER_CLIP 2

enum {
    ID_LBL_SEARCH = 200, ID_SEARCH, ID_LIST,
    ID_LBL_ENTRY, ID_ENTRY, ID_LBL_SECRET, ID_SECRET,
    ID_SHOW, ID_COPY, ID_SEP,
    ID_ADD, ID_MODIFY, ID_DELETE, ID_GEN, ID_PASSWD, ID_LOCK,
    ID_STATUS,
    ID_D_EDIT0 = 301,              /* 301..303 */
    ID_D_CHECK = 310, ID_D_ERR, ID_D_MSG,
    ID_STRENGTH = 320
};

/* ===================== globals ===================== */

static HINSTANCE g_inst;
static HFONT     g_font;
static Vault     g_vault;
static char      g_path[MAX_PATH];
static ULONGLONG g_last_activity;
static BOOL      g_lock_req;       /* someone asked to lock                 */
static BOOL      g_locked;         /* vault currently locked / not loaded   */
static DWORD     g_clip_seq;
static HWND      g_main, h_search, h_list, h_secret, h_show, h_status;
static BOOL      g_showing;
static char      g_err[160];

/* ===================== small helpers ===================== */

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

static BOOL contains_ci(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    if (!nl) return TRUE;
    for (; *hay; hay++)
        if (_strnicmp(hay, needle, nl) == 0) return TRUE;
    return FALSE;
}

static BOOL valid_name(const char *s) {
    return s[0] && s[0] != '#' && !strchr(s, '\t') && strlen(s) < NAME_LEN;
}

static const char *check_secret(const char *s) {
    if (!s[0])                  return "The secret cannot be empty.";
    if (strchr(s, '\t'))        return "The secret cannot contain a tab character.";
    if (strlen(s) >= VALUE_LEN) return "The secret is too long (maximum 511 characters).";
    return NULL;
}

static void make_font(void) {
    NONCLIENTMETRICSA ncm;
    memset(&ncm, 0, sizeof ncm);
    ncm.cbSize = sizeof ncm;
    if (SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0))
        g_font = CreateFontIndirectA(&ncm.lfMessageFont);
    if (!g_font) g_font = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
}

static BOOL CALLBACK set_font_cb(HWND h, LPARAM l) {
    (void)l;
    SendMessageA(h, WM_SETFONT, (WPARAM)g_font, TRUE);
    return TRUE;
}

/* Any key press or mouse action inside our windows counts as activity. */
static void track(const MSG *m) {
    if ((m->message >= WM_KEYFIRST   && m->message <= WM_KEYLAST) ||
        (m->message >= WM_MOUSEFIRST && m->message <= WM_MOUSELAST))
        g_last_activity = GetTickCount64();
}

static void set_status(const char *fmt, ...) {
    char buf[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (h_status) SendMessageA(h_status, SB_SETTEXTA, 0, (LPARAM)buf);
}

/* ===================== clipboard with auto-clear ===================== */

static void clip_flag(const char *fmt_name) {   /* keep out of Win+V history */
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

/* Copies text and (re)starts the 15-second clear timer. */
static BOOL copy_secret(const char *text) {
    if (!clip_copy(text)) return FALSE;
    SetTimer(g_main, TIMER_CLIP, CLIP_SECONDS * 1000, NULL);
    return TRUE;
}

/* ===================== password generator ===================== */

static BOOL gen_password(char *out, int len, BOOL symbols) {
    static const char letters_digits[] =
        "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    static const char with_symbols[] =
        "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+";
    const char *set = symbols ? with_symbols : letters_digits;
    int n = (int)strlen(set);
    int limit = 256 - (256 % n);               /* rejection sampling: no bias */
    int i = 0;
    while (i < len) {
        BYTE b;
        if (!crypto_random(&b, 1)) return FALSE;
        if (b < limit) out[i++] = set[b % n];
    }
    out[len] = '\0';
    return TRUE;
}

/* ===================== generic modal dialog ===================== */

typedef struct DlgData {
    const char *title, *message, *ok_text;
    int         nfields;
    const char *labels[3];
    BOOL        is_password[3];
    const char *init[3];
    const char *check_text;
    BOOL        checked;
    const char *(*validate)(struct DlgData *);
    BOOL        clear_on_error;
    /* results / state */
    char        val[3][DLG_BUF];
    BOOL        ok, done, force_close;
    HWND        edit[3], check, err;
} DlgData;

static void dlg_wipe(DlgData *d) { SecureZeroMemory(d->val, sizeof d->val); }

static void build_dialog(HWND h, DlgData *d) {
    const int M = 14, CW = 360, W = CW - 2 * M;
    int y = M;

    if (d->message) {
        CreateWindowExA(0, "STATIC", d->message,
                        WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
                        M, y, W, 36, h, (HMENU)(INT_PTR)ID_D_MSG, g_inst, NULL);
        y += 44;
    }
    for (int i = 0; i < d->nfields; i++) {
        CreateWindowExA(0, "STATIC", d->labels[i],
                        WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
                        M, y, W, 18, h, NULL, g_inst, NULL);
        DWORD st = WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL |
                   (d->is_password[i] ? ES_PASSWORD : 0);
        d->edit[i] = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT",
                        d->init[i] ? d->init[i] : "", st,
                        M, y + 20, W, 24, h,
                        (HMENU)(INT_PTR)(ID_D_EDIT0 + i), g_inst, NULL);
        SendMessageA(d->edit[i], EM_LIMITTEXT, DLG_BUF - 1, 0);
        y += 54;
    }
    if (d->check_text) {
        d->check = CreateWindowExA(0, "BUTTON", d->check_text,
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                        M, y, W, 22, h, (HMENU)(INT_PTR)ID_D_CHECK, g_inst, NULL);
        SendMessageA(d->check, BM_SETCHECK,
                     d->checked ? BST_CHECKED : BST_UNCHECKED, 0);
        y += 30;
    }
    d->err = CreateWindowExA(0, "STATIC", "",
                        WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
                        M, y, W, 34, h, (HMENU)(INT_PTR)ID_D_ERR, g_inst, NULL);
    y += 40;

    CreateWindowExA(0, "BUTTON", d->ok_text ? d->ok_text : "OK",
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                    CW - M - 184, y, 88, 28, h, (HMENU)(INT_PTR)IDOK, g_inst, NULL);
    CreateWindowExA(0, "BUTTON", "Cancel",
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
                    CW - M - 88, y, 88, 28, h, (HMENU)(INT_PTR)IDCANCEL, g_inst, NULL);
    y += 28 + M;

    EnumChildWindows(h, set_font_cb, 0);

    RECT r = { 0, 0, CW, y };
    AdjustWindowRectEx(&r, WS_POPUP | WS_CAPTION | WS_SYSMENU, FALSE,
                       WS_EX_DLGMODALFRAME);
    SetWindowPos(h, NULL, 0, 0, r.right - r.left, r.bottom - r.top,
                 SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
}

static void dlg_accept(DlgData *d) {
    for (int i = 0; i < d->nfields; i++)
        GetWindowTextA(d->edit[i], d->val[i], DLG_BUF);
    if (d->check)
        d->checked = SendMessageA(d->check, BM_GETCHECK, 0, 0) == BST_CHECKED;

    if (d->validate) {
        const char *e = d->validate(d);
        if (e) {
            SetWindowTextA(d->err, e);
            if (d->force_close) { d->done = TRUE; return; }
            if (d->clear_on_error)
                for (int i = 0; i < d->nfields; i++)
                    if (d->is_password[i]) SetWindowTextA(d->edit[i], "");
            if (d->nfields) SetFocus(d->edit[0]);
            return;
        }
    }
    d->ok = TRUE;
    d->done = TRUE;
}

static LRESULT CALLBACK DlgProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    DlgData *d = (DlgData *)GetWindowLongPtrA(h, GWLP_USERDATA);
    switch (m) {
    case WM_CREATE:
        d = (DlgData *)((CREATESTRUCTA *)l)->lpCreateParams;
        SetWindowLongPtrA(h, GWLP_USERDATA, (LONG_PTR)d);
        build_dialog(h, d);
        return 0;
    case WM_COMMAND:
        if (d) {
            if (LOWORD(w) == IDOK)          dlg_accept(d);
            else if (LOWORD(w) == IDCANCEL) d->done = TRUE;
        }
        return 0;
    case WM_CLOSE:
        if (d) d->done = TRUE;
        return 0;
    case WM_CTLCOLORSTATIC:
        if (d && (HWND)l == d->err) {
            SetTextColor((HDC)w, RGB(180, 0, 0));
            SetBkMode((HDC)w, TRANSPARENT);
            return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
        }
        break;
    }
    return DefWindowProcA(h, m, w, l);
}

static void center_window(HWND h, HWND owner) {
    RECT r, o;
    GetWindowRect(h, &r);
    if (owner && IsWindowVisible(owner) && !IsIconic(owner))
        GetWindowRect(owner, &o);
    else
        SystemParametersInfoA(SPI_GETWORKAREA, 0, &o, 0);
    int x = o.left + ((o.right - o.left) - (r.right - r.left)) / 2;
    int y = o.top  + ((o.bottom - o.top) - (r.bottom - r.top)) / 2;
    SetWindowPos(h, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
}

static BOOL run_dialog(HWND owner, DlgData *d) {
    d->ok = d->done = d->force_close = FALSE;
    HWND h = CreateWindowExA(WS_EX_DLGMODALFRAME, "SMDialog", d->title,
                             WS_POPUP | WS_CAPTION | WS_SYSMENU,
                             0, 0, 300, 200, owner, NULL, g_inst, d);
    if (!h) return FALSE;
    center_window(h, owner);
    if (owner) EnableWindow(owner, FALSE);
    ShowWindow(h, SW_SHOW);
    SetForegroundWindow(h);
    if (d->nfields) SetFocus(d->edit[0]);

    MSG m;
    while (!d->done && !g_lock_req) {
        BOOL r = GetMessageA(&m, NULL, 0, 0);
        if (r == 0) { PostQuitMessage((int)m.wParam); break; }
        if (r < 0) break;
        track(&m);

        if (m.message == WM_KEYDOWN && IsChild(h, m.hwnd)) {
            int id = GetDlgCtrlID(m.hwnd);
            if (m.wParam == VK_RETURN && id >= ID_D_EDIT0 && id <= ID_D_EDIT0 + 2) {
                SendMessageA(h, WM_COMMAND, IDOK, 0);
                continue;
            }
            if (m.wParam == VK_ESCAPE) {
                SendMessageA(h, WM_COMMAND, IDCANCEL, 0);
                continue;
            }
        }
        if (!IsDialogMessageA(h, &m)) {
            TranslateMessage(&m);
            DispatchMessageA(&m);
        }
    }

    for (int i = 0; i < d->nfields; i++)
        if (d->edit[i]) SetWindowTextA(d->edit[i], "");
    if (owner) EnableWindow(owner, TRUE);
    DestroyWindow(h);
    return d->ok && !g_lock_req;
}

/* ===================== validators ===================== */

static int g_attempts;

static const char *v_unlock(DlgData *d) {
    if (vault_open(&g_vault, g_path, d->val[0])) return NULL;
    g_attempts++;
    Sleep(1000 * g_attempts);
    if (g_attempts >= 3) {
        d->force_close = TRUE;
        return "Too many failed attempts.";
    }
    snprintf(g_err, sizeof g_err,
             "Wrong password or corrupted vault (%d/3).", g_attempts);
    return g_err;
}

static const char *v_create(DlgData *d) {
    if (strlen(d->val[0]) < 8)           return "The password must be at least 8 characters.";
    if (strcmp(d->val[0], d->val[1]))    return "The two passwords differ.";
    return NULL;
}

static const char *v_add(DlgData *d) {
    const char *e;
    if (!valid_name(d->val[0]))
        return "Invalid name: empty, starts with #, contains a tab, or longer than 63 characters.";
    if (vault_find(&g_vault, d->val[0]) >= 0)
        return "An entry with this name already exists. Use Modify to change it.";
    if ((e = check_secret(d->val[1])) != NULL) return e;
    if (strcmp(d->val[1], d->val[2]))    return "The two secrets differ.";
    return NULL;
}

static const char *v_modify(DlgData *d) {
    const char *e = check_secret(d->val[0]);
    if (e) return e;
    if (strcmp(d->val[0], d->val[1]))    return "The two secrets differ.";
    return NULL;
}

static const char *v_gen(DlgData *d) {
    if (!valid_name(d->val[0]))
        return "Invalid name: empty, starts with #, contains a tab, or longer than 63 characters.";
    if (vault_find(&g_vault, d->val[0]) >= 0)
        return "An entry with this name already exists. Pick another name, or use Modify.";
    for (const char *p = d->val[1]; *p; p++)
        if (*p < '0' || *p > '9') return "The length must be a whole number.";
    int len = atoi(d->val[1]);
    if (len < 8 || len > 128)            return "The length must be between 8 and 128.";
    return NULL;
}

static const char *v_passwd(DlgData *d) {
    if (strlen(d->val[1]) < 8)           return "The new password must be at least 8 characters.";
    if (strcmp(d->val[1], d->val[2]))    return "The two new passwords differ.";
    Vault chk;
    memset(&chk, 0, sizeof chk);
    BOOL ok = vault_open(&chk, g_path, d->val[0]);
    vault_wipe(&chk);
    if (!ok)                             return "The current password is wrong.";
    return NULL;
}

/* ===================== lock / unlock ===================== */

static BOOL unlock_flow(void) {
    BOOL exists = GetFileAttributesA(g_path) != INVALID_FILE_ATTRIBUTES;
    BOOL ok = FALSE;
    DlgData d;
    memset(&d, 0, sizeof d);

    if (exists) {
        d.title = "Unlock Secrets Vault";
        d.message = "Enter your master password to unlock the vault.";
        d.nfields = 1;
        d.labels[0] = "Master password";
        d.is_password[0] = TRUE;
        d.ok_text = "Unlock";
        d.validate = v_unlock;
        d.clear_on_error = TRUE;
        g_attempts = 0;
        ok = run_dialog(NULL, &d);
    } else {
        d.title = "Create Secrets Vault";
        d.message = "No vault found. Choose a master password. "
                    "It cannot be recovered if you forget it.";
        d.nfields = 2;
        d.labels[0] = "New master password";
        d.labels[1] = "Repeat master password";
        d.is_password[0] = d.is_password[1] = TRUE;
        d.ok_text = "Create";
        d.validate = v_create;
        if (run_dialog(NULL, &d)) {
            ok = vault_create(&g_vault, d.val[0]) && vault_save(&g_vault, g_path);
            if (!ok)
                MessageBoxA(NULL, "Could not create the vault file.",
                            "Secrets Vault", MB_ICONERROR);
            else {
                char strength_msg[160];
                snprintf(strength_msg, sizeof strength_msg,
                         "Master password strength estimate: %s (%.1f bits).",
                         algo_strength_label(algo_password_bits(d.val[0])),
                         algo_password_bits(d.val[0]));
                MessageBoxA(NULL, strength_msg, "Secrets Vault", MB_ICONINFORMATION);
            }
        }
    }
    dlg_wipe(&d);
    if (!ok) vault_wipe(&g_vault);
    return ok;
}

/* ===================== list / selection ===================== */

static BOOL selected_name(char *out, size_t n) {
    LRESULT sel = SendMessageA(h_list, LB_GETCURSEL, 0, 0);
    if (sel == LB_ERR) return FALSE;
    LRESULT len = SendMessageA(h_list, LB_GETTEXTLEN, (WPARAM)sel, 0);
    if (len == LB_ERR || (size_t)len >= n) return FALSE;
    SendMessageA(h_list, LB_GETTEXT, (WPARAM)sel, (LPARAM)out);
    return TRUE;
}

static void on_selection_changed(void) {
    char n[NAME_LEN + 8];
    BOOL sel = selected_name(n, sizeof n);
    g_showing = FALSE;
    SetWindowTextA(h_show, "Show");
    SetWindowTextA(GetDlgItem(g_main, ID_ENTRY), sel ? n : "(no entry selected)");
    SetWindowTextA(h_secret, sel ? "********" : "");

    char strength[96] = "";
    int i = sel ? vault_find(&g_vault, n) : -1;
    if (i >= 0) {
        double bits = algo_password_bits(g_vault.items[i].value);
        snprintf(strength, sizeof strength, "Password strength: %s (%.1f bits)",
                 algo_strength_label(bits), bits);
    }
    SetWindowTextA(GetDlgItem(g_main, ID_STRENGTH), strength);
    EnableWindow(GetDlgItem(g_main, ID_SHOW),   sel);
    EnableWindow(GetDlgItem(g_main, ID_COPY),   sel);
    EnableWindow(GetDlgItem(g_main, ID_MODIFY), sel);
    EnableWindow(GetDlgItem(g_main, ID_DELETE), sel);
}

static void refresh_list(const char *keep) {
    if (g_locked || !h_list) return;
    char filter[DLG_BUF], cur[NAME_LEN + 8];
    GetWindowTextA(h_search, filter, sizeof filter);
    if (!keep && selected_name(cur, sizeof cur)) keep = cur;

    SendMessageA(h_list, WM_SETREDRAW, FALSE, 0);
    SendMessageA(h_list, LB_RESETCONTENT, 0, 0);
    int shown = 0, sel = -1;
    for (int i = 0; i < g_vault.count; i++) {
        const char *nm = g_vault.items[i].name;
        if (!contains_ci(nm, filter)) continue;
        LRESULT idx = SendMessageA(h_list, LB_ADDSTRING, 0, (LPARAM)nm);
        if (keep && strcmp(nm, keep) == 0) sel = (int)idx;
        shown++;
    }
    /* nothing matched: list the closest name (not selected automatically) */
    int suggestion = -1;
    if (shown == 0 && filter[0]) {
        suggestion = algo_closest_name(&g_vault, filter);
        if (suggestion >= 0)
            SendMessageA(h_list, LB_ADDSTRING, 0,
                         (LPARAM)g_vault.items[suggestion].name);
    }
    if (sel >= 0) SendMessageA(h_list, LB_SETCURSEL, (WPARAM)sel, 0);
    SendMessageA(h_list, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(h_list, NULL, TRUE);
    on_selection_changed();

    if (suggestion >= 0)
        set_status("No match. Did you mean '%s'? It is shown in the list.",
                   g_vault.items[suggestion].name);
    else if (filter[0])
        set_status(shown ? "" : "No match.");

    char c[128];
    snprintf(c, sizeof c, "%d of %d entries", shown, g_vault.count);
    SendMessageA(h_status, SB_SETTEXTA, 1, (LPARAM)c);
}

/* ===================== actions ===================== */

static void do_toggle_show(void) {
    char n[NAME_LEN + 8];
    if (!selected_name(n, sizeof n)) return;
    int i = vault_find(&g_vault, n);
    if (i < 0) return;
    g_showing = !g_showing;
    SetWindowTextA(h_secret, g_showing ? g_vault.items[i].value : "********");
    SetWindowTextA(h_show, g_showing ? "Hide" : "Show");
}

static void do_copy(void) {
    char n[NAME_LEN + 8];
    if (!selected_name(n, sizeof n)) { set_status("Select an entry first."); return; }
    int i = vault_find(&g_vault, n);
    if (i < 0) return;
    if (copy_secret(g_vault.items[i].value))
        set_status("Copied '%s'. The clipboard clears in %d seconds.", n, CLIP_SECONDS);
    else
        set_status("Could not access the clipboard.");
}

static void do_add(void) {
    DlgData d;
    memset(&d, 0, sizeof d);
    d.title = "Add entry";
    d.nfields = 3;
    d.labels[0] = "Name: ";
    d.labels[1] = "Secret: ";
    d.labels[2] = "Repeat secret: ";
    d.is_password[1] = d.is_password[2] = TRUE;
    d.ok_text = "Add";
    d.validate = v_add;

    if (run_dialog(g_main, &d)) {
        if (vault_set(&g_vault, d.val[0], d.val[1]) &&
            vault_save(&g_vault, g_path)) {
            refresh_list(d.val[0]);
            set_status("Added '%s'. Password strength: %s (%.1f bits).",
                       d.val[0], algo_strength_label(algo_password_bits(d.val[1])),
                       algo_password_bits(d.val[1]));
        } else {
            vault_remove(&g_vault, d.val[0]);
            set_status("Failed to save. Nothing was added.");
        }
    }
    dlg_wipe(&d);
}

static void do_modify(void) {
    char name[NAME_LEN + 8], msg[160], old[VALUE_LEN];
    if (!selected_name(name, sizeof name)) return;
    int i = vault_find(&g_vault, name);
    if (i < 0) return;

    DlgData d;
    memset(&d, 0, sizeof d);
    snprintf(msg, sizeof msg, "Replace the secret of '%s'. The old secret will be lost.", name);
    d.title = "Modify secret";
    d.message = msg;
    d.nfields = 2;
    d.labels[0] = "New secret";
    d.labels[1] = "Repeat new secret";
    d.is_password[0] = d.is_password[1] = TRUE;
    d.ok_text = "Modify";
    d.validate = v_modify;

    if (run_dialog(g_main, &d)) {
        memcpy(old, g_vault.items[i].value, VALUE_LEN);
        if (vault_set(&g_vault, name, d.val[0]) && vault_save(&g_vault, g_path)) {
            refresh_list(name);
            set_status("Updated '%s'. Password strength: %s (%.1f bits).",
                       name, algo_strength_label(algo_password_bits(d.val[0])),
                       algo_password_bits(d.val[0]));
        } else {
            vault_set(&g_vault, name, old);
            set_status("Failed to save. The old secret was kept.");
        }
        SecureZeroMemory(old, sizeof old);
    }
    dlg_wipe(&d);
}

static void do_delete(void) {
    char name[NAME_LEN + 8], msg[160];
    if (!selected_name(name, sizeof name)) return;
    int i = vault_find(&g_vault, name);
    if (i < 0) return;

    DlgData d;
    memset(&d, 0, sizeof d);
    snprintf(msg, sizeof msg, "Delete '%s' permanently? This cannot be undone.", name);
    d.title = "Delete entry";
    d.message = msg;
    d.ok_text = "Delete";

    if (run_dialog(g_main, &d)) {
        Entry backup = g_vault.items[i];
        if (vault_remove(&g_vault, name) && vault_save(&g_vault, g_path)) {
            g_showing = FALSE;
            refresh_list("");
            set_status("Deleted '%s'.", name);
        } else {
            vault_set(&g_vault, backup.name, backup.value);
            set_status("Failed to save. The entry was kept.");
        }
        SecureZeroMemory(&backup, sizeof backup);
    }
    dlg_wipe(&d);
}

static void do_generate(void) {
    char pw[VALUE_LEN];
    DlgData d;
    memset(&d, 0, sizeof d);
    d.title = "Generate password";
    d.message = "Creates a random password, saves it in the vault, and copies it to the clipboard.";
    d.nfields = 2;
    d.labels[0] = "Name for the new entry";
    d.labels[1] = "Length (8 to 128)";
    d.init[1] = "20";
    d.check_text = "Include symbols (!@#$%...). Some websites reject them.";
    d.checked = TRUE;
    d.ok_text = "Generate";
    d.validate = v_gen;

    if (run_dialog(g_main, &d)) {
        int len = atoi(d.val[1]);
        if (gen_password(pw, len, d.checked) &&
            vault_set(&g_vault, d.val[0], pw) &&
            vault_save(&g_vault, g_path)) {
            refresh_list(d.val[0]);
            if (copy_secret(pw))
                set_status("Created '%s' (%d chars, %s, %.1f bits). Clipboard clears in %d s.",
                           d.val[0], len, algo_strength_label(algo_password_bits(pw)),
                           algo_password_bits(pw), CLIP_SECONDS);
            else
                set_status("Created '%s' (%s, %.1f bits). Use Copy to get it.",
                           d.val[0], algo_strength_label(algo_password_bits(pw)),
                           algo_password_bits(pw));
        } else {
            vault_remove(&g_vault, d.val[0]);
            set_status("Failed to generate or save the password.");
        }
    }
    SecureZeroMemory(pw, sizeof pw);
    dlg_wipe(&d);
}

static void do_passwd(void) {
    DlgData d;
    memset(&d, 0, sizeof d);
    d.title = "Change master password";
    d.nfields = 3;
    d.labels[0] = "Current master password";
    d.labels[1] = "New master password";
    d.labels[2] = "Repeat new password";
    d.is_password[0] = d.is_password[1] = d.is_password[2] = TRUE;
    d.ok_text = "Change";
    d.validate = v_passwd;
    d.clear_on_error = FALSE;

    if (run_dialog(g_main, &d)) {
        BYTE salt[SALT_LEN], key[KEY_LEN];
        ULONG iters = g_vault.iters;
        memcpy(salt, g_vault.salt, SALT_LEN);
        memcpy(key, g_vault.key, KEY_LEN);

        if (vault_rekey(&g_vault, d.val[1]) && vault_save(&g_vault, g_path)) {
            set_status("Master password changed. Strength: %s (%.1f bits).",
                       algo_strength_label(algo_password_bits(d.val[1])),
                       algo_password_bits(d.val[1]));
        } else {
            memcpy(g_vault.salt, salt, SALT_LEN);
            memcpy(g_vault.key, key, KEY_LEN);
            g_vault.iters = iters;
            set_status("Failed to change the master password. Nothing changed.");
        }
        SecureZeroMemory(salt, sizeof salt);
        SecureZeroMemory(key, sizeof key);
    }
    dlg_wipe(&d);
}

static void perform_lock(void) {
    g_lock_req = FALSE;
    g_locked = TRUE;
    vault_wipe(&g_vault);
    SendMessageA(h_list, LB_RESETCONTENT, 0, 0);
    SetWindowTextA(h_search, "");
    on_selection_changed();
    clip_clear_if_seq(g_clip_seq);
    ShowWindow(g_main, SW_HIDE);

    if (!unlock_flow()) {
        DestroyWindow(g_main);
        return;
    }
    g_locked = FALSE;
    g_last_activity = GetTickCount64();
    refresh_list("");
    ShowWindow(g_main, IsIconic(g_main) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(g_main);
    set_status("Vault unlocked.");
}

/* ===================== main window ===================== */

static const struct { int id; const char *text; } k_btn[] = {
    { ID_ADD,    "Add entry" },
    { ID_MODIFY, "Modify secret" },
    { ID_DELETE, "Delete entry" },
    { ID_GEN,    "Generate password" },
    { ID_PASSWD, "Change master password" },
    { ID_LOCK,   "Lock now" },
};

static HWND mk(HWND p, const char *cls, const char *txt, DWORD style,
               DWORD ex, int id) {
    return CreateWindowExA(ex, cls, txt, WS_CHILD | WS_VISIBLE | style,
                           0, 0, 10, 10, p, (HMENU)(INT_PTR)id, g_inst, NULL);
}

static void create_main_controls(HWND h) {
    mk(h, "STATIC", "Search:", SS_NOPREFIX, 0, ID_LBL_SEARCH);
    h_search = mk(h, "EDIT", "", WS_TABSTOP | ES_AUTOHSCROLL, WS_EX_CLIENTEDGE, ID_SEARCH);
    h_list   = mk(h, "LISTBOX", "", WS_TABSTOP | WS_VSCROLL | LBS_NOTIFY |
                  LBS_NOINTEGRALHEIGHT, WS_EX_CLIENTEDGE, ID_LIST);

    mk(h, "STATIC", "Selected entry:", SS_NOPREFIX, 0, ID_LBL_ENTRY);
    mk(h, "STATIC", "(no entry selected)", SS_NOPREFIX | SS_ENDELLIPSIS, 0, ID_ENTRY);
    mk(h, "STATIC", "Secret:", SS_NOPREFIX, 0, ID_LBL_SECRET);
    h_secret = mk(h, "EDIT", "", ES_AUTOHSCROLL | ES_READONLY, WS_EX_CLIENTEDGE, ID_SECRET);
    mk(h, "STATIC", "", SS_NOPREFIX, 0, ID_STRENGTH);
    h_show   = mk(h, "BUTTON", "Show", WS_TABSTOP | BS_PUSHBUTTON, 0, ID_SHOW);
    mk(h, "BUTTON", "Copy", WS_TABSTOP | BS_PUSHBUTTON, 0, ID_COPY);
    mk(h, "STATIC", "", SS_ETCHEDHORZ, 0, ID_SEP);

    for (size_t i = 0; i < sizeof k_btn / sizeof k_btn[0]; i++)
        mk(h, "BUTTON", k_btn[i].text, WS_TABSTOP | BS_PUSHBUTTON, 0, k_btn[i].id);

    h_status = CreateWindowExA(0, STATUSCLASSNAMEA, "", WS_CHILD | WS_VISIBLE,
                               0, 0, 0, 0, h, (HMENU)(INT_PTR)ID_STATUS, g_inst, NULL);
    EnumChildWindows(h, set_font_cb, 0);
}

static void layout(int cw, int ch) {
    if (!h_status) return;
    const int M = 12;
    SendMessageA(h_status, WM_SIZE, 0, 0);
    RECT sr;
    GetWindowRect(h_status, &sr);
    int sh = sr.bottom - sr.top;
    int parts[2] = { cw - 150 > 100 ? cw - 150 : 100, -1 };
    SendMessageA(h_status, SB_SETPARTS, 2, (LPARAM)parts);

    int lw = (cw - 3 * M) * 45 / 100;
    if (lw < 200) lw = 200;
    int rx = lw + 2 * M, rw = cw - rx - M;
    if (rw < 150) rw = 150;

    MoveWindow(GetDlgItem(g_main, ID_LBL_SEARCH), M, M, lw, 18, TRUE);
    MoveWindow(h_search, M, M + 18, lw, 24, TRUE);
    MoveWindow(h_list, M, M + 48, lw, ch - sh - (M + 48) - M, TRUE);

    int y = M, half = (rw - 8) / 2;
    MoveWindow(GetDlgItem(g_main, ID_LBL_ENTRY), rx, y, rw, 18, TRUE);  y += 18;
    MoveWindow(GetDlgItem(g_main, ID_ENTRY), rx, y, rw, 20, TRUE);      y += 28;
    MoveWindow(GetDlgItem(g_main, ID_LBL_SECRET), rx, y, rw, 18, TRUE); y += 18;
    MoveWindow(h_secret, rx, y, rw, 26, TRUE);                          y += 30;
    MoveWindow(GetDlgItem(g_main, ID_STRENGTH), rx, y, rw, 18, TRUE);   y += 26;
    MoveWindow(h_show, rx, y, half, 30, TRUE);
    MoveWindow(GetDlgItem(g_main, ID_COPY), rx + half + 8, y, half, 30, TRUE);
    y += 42;
    MoveWindow(GetDlgItem(g_main, ID_SEP), rx, y, rw, 2, TRUE);         y += 14;
    for (size_t i = 0; i < sizeof k_btn / sizeof k_btn[0]; i++) {
        MoveWindow(GetDlgItem(g_main, k_btn[i].id), rx, y, rw, 30, TRUE);
        y += 36;
    }
}

static LRESULT CALLBACK MainProc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_CREATE:
        create_main_controls(h);
        return 0;

    case WM_SIZE:
        layout(LOWORD(l), HIWORD(l));
        return 0;

    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)l;
        mm->ptMinTrackSize.x = 600;
        mm->ptMinTrackSize.y = 520;
        return 0;
    }

    case WM_COMMAND: {
        int id = LOWORD(w), code = HIWORD(w);
        if (g_locked) return 0;
        switch (id) {
        case ID_SEARCH: if (code == EN_CHANGE) refresh_list(NULL); break;
        case ID_LIST:
            if (code == LBN_SELCHANGE) on_selection_changed();
            else if (code == LBN_DBLCLK) do_copy();
            break;
        case ID_SHOW:   do_toggle_show(); break;
        case ID_COPY:   do_copy();        break;
        case ID_ADD:    do_add();         break;
        case ID_MODIFY: do_modify();      break;
        case ID_DELETE: do_delete();      break;
        case ID_GEN:    do_generate();    break;
        case ID_PASSWD: do_passwd();      break;
        case ID_LOCK:   g_lock_req = TRUE; break;
        }
        return 0;
    }

    case WM_TIMER:
        if (w == TIMER_IDLE) {
            if (!g_locked && !g_lock_req &&
                GetTickCount64() - g_last_activity >
                    (ULONGLONG)IDLE_LOCK_SECONDS * 1000ULL)
                g_lock_req = TRUE;
        } else if (w == TIMER_CLIP) {
            KillTimer(h, TIMER_CLIP);
            clip_clear_if_seq(g_clip_seq);
            set_status("Clipboard cleared.");
        }
        return 0;

    case WM_DESTROY:
        KillTimer(h, TIMER_IDLE);
        KillTimer(h, TIMER_CLIP);
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(h, m, w, l);
}

/* ===================== exported entry point ===================== */

int run_gui(void) {
    g_inst = GetModuleHandleA(NULL);

    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_BAR_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);
    make_font();
    get_vault_path(g_path, sizeof g_path);
    VirtualLock(&g_vault, sizeof g_vault);

    WNDCLASSEXA wc;
    memset(&wc, 0, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.hInstance = g_inst;
    wc.hCursor = LoadCursorA(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_BTNFACE + 1);

    wc.lpfnWndProc = DlgProc;
    wc.lpszClassName = "SMDialog";
    RegisterClassExA(&wc);

    wc.lpfnWndProc = MainProc;
    wc.lpszClassName = "SMMain";
    wc.hIcon = LoadIconA(NULL, IDI_APPLICATION);
    RegisterClassExA(&wc);

    g_locked = TRUE;
    if (!unlock_flow()) return 1;
    g_locked = FALSE;
    g_last_activity = GetTickCount64();

    g_main = CreateWindowExA(0, "SMMain", "Secrets Vault",
                             WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                             CW_USEDEFAULT, CW_USEDEFAULT, 720, 540,
                             NULL, NULL, g_inst, NULL);
    if (!g_main) { vault_wipe(&g_vault); return 1; }

    ShowWindow(g_main, SW_SHOWDEFAULT);
    UpdateWindow(g_main);
    refresh_list("");
    set_status("Vault unlocked. Auto-locks after %d seconds of inactivity.",
               IDLE_LOCK_SECONDS);
    SetTimer(g_main, TIMER_IDLE, 300, NULL);

    MSG m;
    while (GetMessageA(&m, NULL, 0, 0) > 0) {
        track(&m);
        if (!IsDialogMessageA(g_main, &m)) {
            TranslateMessage(&m);
            DispatchMessageA(&m);
        }
        if (g_lock_req) perform_lock();
    }

    clip_clear_if_seq(g_clip_seq);
    vault_wipe(&g_vault);
    return 0;
}