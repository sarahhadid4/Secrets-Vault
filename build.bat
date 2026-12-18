@echo off
setlocal
where gcc >nul 2>nul
if errorlevel 1 (
  echo GCC was not found. Install MinGW-w64 and add its bin folder to PATH.
  pause
  exit /b 1
)

gcc -std=c11 -O2 -Wall -Wextra -D_WIN32_WINNT=0x0601 ^
  main.c gui.c vault.c crypto.c algo.c ^
  -o secrets.exe -lbcrypt -lcomctl32 -lgdi32 -luser32 -lm

if errorlevel 1 (
  echo Build failed. The existing executable was not replaced.
  pause
  exit /b 1
)

echo Build successful. Run secrets.exe to use the updated application.
pause
