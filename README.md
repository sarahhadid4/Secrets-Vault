# Secrets Vault

A C-based secrets manager with a Windows console interface and GUI.

## Features

- Create and manage a local secrets vault.
- Add, view, modify, copy, list, and delete saved entries through the console interface.
- Windows GUI implementation.
- Password generation and cryptographic functionality implemented in the C source files.
- Levenshtein-distance fuzzy name matching to suggest similar entry names.
- Password entropy estimation. The estimate is theoretical and does not detect dictionary words or predictable patterns.

## Project structure

- `secrets/`: Main application source code, GUI, algorithms, and Windows build script.
- `secrets_v1/`: Earlier console version of the project.
- `c-vault/`: Additional C vault source file.

The main, current implementation is in `secrets/`.

## Requirements

- Windows
- MinGW-w64 GCC
- GCC available in your system `PATH`

## Build the main application

1. Install MinGW-w64 and make sure `gcc` is available in `PATH`.
2. Open Command Prompt.
3. Change directory to the `secrets` folder.
4. Run:

```bat
build.bat
```

The script compiles the source files into `secrets.exe`. It links against Windows BCrypt, common controls, GUI libraries, and `libm`.

To build manually:

```bash
gcc -std=c11 -O2 -Wall -Wextra -D_WIN32_WINNT=0x0601 main.c gui.c vault.c crypto.c algo.c -o secrets.exe -lbcrypt -lcomctl32 -lgdi32 -luser32 -lm
```

## Algorithms

See [`secrets/ALGORITHMS_README.txt`](secrets/ALGORITHMS_README.txt) for details about fuzzy name matching and password entropy estimation.

## Important security note

This repository contains source code only. Runtime vault data and precompiled executables have been excluded. Do not commit real vault files, master passwords, encryption keys, or other personal secrets. Review the cryptographic implementation and storage design before using the application to protect sensitive information.

## License

No license has been added. All rights remain with the respective author(s) unless a license is added.
