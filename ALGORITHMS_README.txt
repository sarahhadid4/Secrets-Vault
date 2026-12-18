SECRETS VAULT - ALGORITHM INTEGRATION

Two algorithms are included:

1. Levenshtein distance / fuzzy name matching
   - The GUI search suggests the closest saved entry when the search has no matches.
   - The console list, get, copy, modify, and delete commands now suggest the closest
     saved entry when a name is not found.
   - A suggestion does not automatically select or modify an entry.

2. Password entropy estimation
   - The GUI reports an estimate after adding or modifying a saved secret, generating
     a password, creating a vault, or changing the master password.
   - The console reports an estimate after adding or modifying a saved secret,
     generating a password, and creating/changing the master password.
   - The estimate is theoretical and does not detect dictionary words or predictable
     patterns. It is not a password hash and does not encrypt anything.

IMPORTANT BUILD NOTE
The .exe files included in the original ZIP are precompiled binaries. Editing C files
will not change those binaries. Run build.bat in this folder with MinGW-w64 GCC installed
to compile the updated sources and replace secrets.exe.

The build command links Windows BCrypt, common controls, GUI libraries, and libm.
No vault data file is changed by building the program.
