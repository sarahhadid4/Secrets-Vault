#pragma once
/*
 * algo.h - the two helper algorithms used by the console (main.c)
 *          and the GUI (gui.c).
 *
 *  1. Levenshtein distance (edit distance)  -> "Did you mean ...?"
 *  2. Password entropy estimation           -> strength meter
 */
#include "vault.h"

/* ---------- 1. Levenshtein distance ---------- */

/* Minimum number of single-character insertions, deletions or
   substitutions that turn a into b. Case-insensitive. */
int algo_edit_distance(const char *a, const char *b);

/* Like algo_edit_distance, but also compares typed with the START of
   name (same length), so a half-typed word like "gti" still matches
   "github". Returns the smaller of the two distances. */
int algo_fuzzy_distance(const char *typed, const char *name);

/* How many edits we accept as "similar" for a word of this length. */
int algo_max_distance(const char *typed);

/* Index of the vault entry whose name is closest to typed, or -1 when
   nothing is within algo_max_distance(typed). */
int algo_closest_name(const Vault *v, const char *typed);

/* ---------- 2. Password entropy estimation ---------- */

/* bits = length * log2(pool), pool = size of the character classes used. */
double algo_password_bits(const char *password);

/* 0 = Very weak, 1 = Weak, 2 = Medium, 3 = Strong */
int algo_strength_level(double bits);
const char *algo_strength_label(double bits);
