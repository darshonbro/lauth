@echo off
setlocal enabledelayedexpansion

REM Locate Visual Studio BuildTools / MSVC vcvars64.bat
set "VCVARS="
for %%P in (
  "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
  "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
) do (
  if exist %%P (
    set "VCVARS=%%~P"
    goto :found_vs
  )
)

echo [ERROR] Could not locate MSVC vcvars64.bat!
exit /b 1

:found_vs
echo [L_AUTH SDK] Initializing MSVC x64 toolchain from "%VCVARS%"
call "%VCVARS%" >nul

set "ROOT=%~dp0"
set "BUILD=%ROOT%build"
if not exist "%BUILD%\obj_lib" mkdir "%BUILD%\obj_lib"
if not exist "%BUILD%\obj_dll" mkdir "%BUILD%\obj_dll"

set "SRCS=%ROOT%src\crypto_cng.cpp %ROOT%src\crypto_curve25519.cpp %ROOT%src\hwid.cpp %ROOT%src\storage.cpp %ROOT%src\http_client.cpp %ROOT%src\integrity.cpp %ROOT%src\json_min.cpp %ROOT%src\lauth_core.cpp"

REM Hardened compiler flags:
REM   /O2 /Gw /Gy  - full optimization + COMDAT folding
REM   /GS /sdl     - buffer security checks + SDL security checks
REM   /guard:cf    - Windows Control Flow Guard (CFG)
REM   /MT          - static CRT (zero external VC++ redistributable dependencies)
REM   /DLAUTH_STRIP_ERROR_STRINGS - replace verbose error text with compact codes in release binaries
REM   IMPORTANT [8]: NEVER define /DLAUTH_ALLOW_TEST_FALLBACK in release builds (forces strict DPAPI only).
set "CFLAGS=/nologo /std:c++20 /O2 /EHsc /W3 /MT /GS /sdl /guard:cf /Gw /Gy /DLAUTH_STRIP_ERROR_STRINGS /I"%ROOT%include" /I"%ROOT%src""

REM Hardened linker flags:
REM   /DYNAMICBASE /HIGHENTROPYVA - 64-bit ASLR
REM   /NXCOMPAT    - DEP (Data Execution Prevention)
REM   /GUARD:CF    - Control Flow Guard enforcement
REM   /DEBUG:NONE  - strip debug symbols & local PDB path leaks
set "LFLAGS=/DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /OPT:REF /OPT:ICF /DEBUG:NONE"
set "LIBS=bcrypt.lib crypt32.lib winhttp.lib advapi32.lib shell32.lib ole32.lib wintrust.lib"

echo [1/5] Building hardened static library (lauth_static.lib)...
cl.exe %CFLAGS% /c %SRCS% /Fo"%BUILD%\obj_lib\\"
if errorlevel 1 exit /b 1
lib.exe /nologo /OUT:"%BUILD%\lauth_static.lib" "%BUILD%\obj_lib\*.obj"
if errorlevel 1 exit /b 1

echo [2/5] Building hardened C-ABI shared library (lauth.dll)...
cl.exe %CFLAGS% /DLAUTH_BUILD_DLL /LD %SRCS% /Fo"%BUILD%\obj_dll\\" /Fe:"%BUILD%\lauth.dll" /link %LFLAGS% /IMPLIB:"%BUILD%\lauth_dll.lib" %LIBS%
if errorlevel 1 exit /b 1

echo [3/5] Building native crypto ^& platform tests (sdk_tests.exe)...
cl.exe %CFLAGS% "%ROOT%tests\test_crypto.cpp" "%BUILD%\lauth_static.lib" /Fo"%BUILD%\test_crypto.obj" /Fe:"%BUILD%\sdk_tests.exe" /link %LFLAGS% %LIBS%
if errorlevel 1 exit /b 1

echo [4/5] Building hardened end-to-end demo client (demo_app.exe)...
cl.exe %CFLAGS% "%ROOT%examples\demo_app.cpp" "%BUILD%\lauth_static.lib" /Fo"%BUILD%\demo_app.obj" /Fe:"%BUILD%\demo_app.exe" /link %LFLAGS% %LIBS%
if errorlevel 1 exit /b 1

echo [5/5] Stamping build-time PE .text (disk + memory) integrity seals into all built binaries...
node "%ROOT%..\cli\src\index.ts" stamp-binary --in "%BUILD%\lauth.dll"
if errorlevel 1 exit /b 1
node "%ROOT%..\cli\src\index.ts" stamp-binary --in "%BUILD%\sdk_tests.exe"
if errorlevel 1 exit /b 1
node "%ROOT%..\cli\src\index.ts" stamp-binary --in "%BUILD%\demo_app.exe"
if errorlevel 1 exit /b 1

echo.
echo [SUCCESS] Built hardened, sealed artifacts in "%BUILD%":
echo   - lauth_static.lib (Hardened static library with CFG + encrypted strings + strict DPAPI)
echo   - lauth.dll        (Sealed hardened C-ABI DLL for C#/.NET, Python, Electron, Go EXEs)
echo   - sdk_tests.exe    (Sealed RFC 7748/8032 + CNG + HWID + DPAPI + integrity test suite)
echo   - demo_app.exe     (Sealed end-to-end demo executable)
endlocal
