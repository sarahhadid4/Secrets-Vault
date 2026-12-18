/*
 * algo.c - Levenshtein distance and password entropy estimation.
 * Pure C, no Windows calls: easy to read and to test on its own.
 */
#define _CRT_SECURE_NO_WARNINGS
#include "algo.h"
#include <string.h>
#include <ctype.h>
#include <math.h>

#define MAX_WORD 128          /* longer inputs are treated as "very far" */
#define FAR_AWAY 1000

/* ======================= 1. Levenshtein distance =======================

   Classic dynamic programming. Think of a table where cell [i][j] holds
   the distance between the first i letters of a and the first j letters
   of b. Each cell is the cheapest of three moves:

       delete  a letter : [i-1][j]   + 1
       insert  a letter : [i][j-1]   + 1
       replace a letter : [i-1][j-1] + (0 if the letters match, else 1)

   Swapping two neighbouring letters also counts as one move, which
   needs the row before the previous one, so three rows are kept:
   O(n*m) time, O(m) memory. */
static int distance_n(const char *a, size_t n, const char *b, size_t m) {
    if (n > MAX_WORD || m > MAX_WORD) return FAR_AWAY;

    int prev2[MAX_WORD + 1], prev[MAX_WORD + 1], cur[MAX_WORD + 1];
    for (size_t j = 0; j <= m; j++) prev[j] = (int)j;

    for (size_t i = 1; i <= n; i++) {
        cur[0] = (int)i;
        for (size_t j = 1; j <= m; j++) {
            int cost = tolower((unsigned char)a[i - 1]) !=
                       tolower((unsigned char)b[j - 1]);
            int del  = prev[j] + 1;
            int ins  = cur[j - 1] + 1;
            int sub  = prev[j - 1] + cost;
            int best = del < ins ? del : ins;
            cur[j]   = best < sub ? best : sub;

            /* swapped neighbours ("gmial" -> "gmail") cost 1, not 2 */
            if (i > 1 && j > 1 &&
                tolower((unsigned char)a[i - 1]) == tolower((unsigned char)b[j - 2]) &&
                tolower((unsigned char)a[i - 2]) == tolower((unsigned char)b[j - 1]) &&
                prev2[j - 2] + 1 < cur[j])
                cur[j] = prev2[j - 2] + 1;
        }
        memcpy(prev2, prev, (m + 1) * sizeof(int));
        memcpy(prev, cur, (m + 1) * sizeof(int));
    }
    return prev[m];
}

int algo_edit_distance(const char *a, const char *b) {
    return distance_n(a, strlen(a), b, strlen(b));
}

int algo_fuzzy_distance(const char *typed, const char *name) {
    size_t tl = strlen(typed), nl = strlen(name);
    int full = distance_n(typed, tl, name, nl);
    if (tl >= nl) return full;
    int prefix = distance_n(typed, tl, name, tl);   /* "gti" vs "git" */
    return prefix < full ? prefix : full;
}

int algo_max_distance(const char *typed) {
    size_t n = strlen(typed);
    if (n <= 2) return 0;      /* too short to guess anything useful */
    if (n <= 5) return 1;
    return 2;
}

int algo_closest_name(const Vault *v, const char *typed) {
    int limit = algo_max_distance(typed);
    int best_i = -1, best_d = limit + 1;
    for (int i = 0; i < v->count; i++) {
        int d = algo_fuzzy_distance(typed, v->items[i].name);
        if (d < best_d) { best_d = d; best_i = i; }
    }
    return best_i;
}

/* ===================== 2. Password entropy estimation =====================

   An attacker who knows WHICH kinds of characters you used must try
   pool^length combinations. In bits that is:

       bits = length * log2(pool)

   pool = 26 (a-z) + 26 (A-Z) + 10 (0-9) + 33 (symbols/space), counting
   only the classes that actually appear. This is an upper-bound estimate:
   it does not detect dictionary words, so "Password1" scores better than
   it deserves. It is still a good quick signal. */
double algo_password_bits(const char *p) {
    int lower = 0, upper = 0, digit = 0, other = 0;
    size_t len = 0;
    for (; *p; p++, len++) {
        unsigned char c = (unsigned char)*p;
        if (islower(c))      lower = 1;
        else if (isupper(c)) upper = 1;
        else if (isdigit(c)) digit = 1;
        else                 other = 1;
    }
    int pool = lower * 26 + upper * 26 + digit * 10 + other * 33;
    return pool ? (double)len * log2((double)pool) : 0.0;
}

int algo_strength_level(double bits) {
    if (bits < 28) return 0;
    if (bits < 40) return 1;
    if (bits < 60) return 2;
    return 3;
}

const char *algo_strength_label(double bits) {
    static const char *names[] = { "Very weak", "Weak", "Medium", "Strong" };
    return names[algo_strength_level(bits)];
}
