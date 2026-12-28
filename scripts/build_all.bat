@echo off
rem usage: scripts\build_all.bat [platform ...]: builds into dist; env: OPTS (extra flags), TAG (added to file names)
rem Needs zig.exe; windows-x64 and windows-x86 need MinGW-w64 (MINGW_X64, MINGW_X86) instead.
rem android-aar (named explicitly, not in the full set) needs the Android NDK (ANDROID_NDK_HOME) and a JDK instead.
set "ME=%~nx0"
cd /d "%~dp0.."
setlocal enabledelayedexpansion
set "HAVEZIG=1"
zig version >nul 2>nul
if errorlevel 1 set "HAVEZIG=0"
call "%~dp0vendor.bat"
if errorlevel 1 (
	call :wait
	exit /b 1
)
if not exist dist mkdir dist
if not defined ROOTS set "ROOTS=roots_trim.h"
if not defined MBEDTLS_DIR set "MBEDTLS_DIR=third_party/mbedtls"
set "WANT= %* "
set "OK=0"
set "BAD=0"
set "SWS=%OPTS%"
if not defined SWS set "SWS=none, the full build"
set "SUF="
if defined TAG set "SUF=-%TAG%"
if not defined MINGW_X64 set "MINGW_X64=x86_64-w64-mingw32-gcc"
if not defined MINGW_X86 set "MINGW_X86=i686-w64-mingw32-gcc"
set "SRC="
for /r src %%f in (*.c) do set "SRC=!SRC! %%f"
for /f "usebackq eol=# tokens=2" %%f in ("scripts\mbedtls_sources.txt") do set "SRC=!SRC! %MBEDTLS_DIR%/%%f"
set "DEFS=-DMBEDTLS_CONFIG_FILE=\"hpwnr_config.h\" -DTF_PSA_CRYPTO_CONFIG_FILE=\"hpwnr_crypto_config.h\" -DROOTS_HEADER=\"%ROOTS%\" -Isrc -Isrc/core -Isrc/cli -Isrc/format -Isrc/net -Isrc/crypto -Isrc/convert -Isrc/data -I%MBEDTLS_DIR%/include -I%MBEDTLS_DIR%/library"
set "DEFS=%DEFS% -I%MBEDTLS_DIR%/tf-psa-crypto/include -I%MBEDTLS_DIR%/tf-psa-crypto/drivers/builtin/include -I%MBEDTLS_DIR%/tf-psa-crypto/drivers/builtin/src -I%MBEDTLS_DIR%/tf-psa-crypto/drivers/pqcp/include -I%MBEDTLS_DIR%/tf-psa-crypto/core -I%MBEDTLS_DIR%/tf-psa-crypto/dispatch -I%MBEDTLS_DIR%/tf-psa-crypto/platform -I%MBEDTLS_DIR%/tf-psa-crypto/utilities -I%MBEDTLS_DIR%/tf-psa-crypto/extras"

for /f "usebackq eol=# tokens=1-3" %%a in ("scripts\targets.tsv") do if not "%%c"=="android" call :one %%a %%b %%c
call :aar
echo.
echo build_all: !OK! built, !BAD! failed
dir /b dist
call :wait
exit /b 0

rem one <name> <zig target, or MinGW compiler for the mingw kinds> <kind>
:one
set "NAME=%~1"
set "TRIPLE=%~2"
set "KIND=%~3"
if "%KIND%"=="mingw64" set "TRIPLE=!MINGW_X64!"
if "%KIND%"=="mingw32" set "TRIPLE=!MINGW_X86!"
if not "!WANT!"=="  " if "!WANT: %NAME% =!"=="!WANT!" exit /b 0
set "EXT="
set "XTRA="
set "GC=-Wl,--gc-sections -s"
set "FL=-Os -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables"
if "%KIND:~0,5%"=="mingw" goto :mingw
rem 64-bit Windows needs unwind tables
if "%KIND%"=="win64" (
	set "EXT=.exe"
	set "XTRA=-lws2_32 -ladvapi32 -lshell32 -lcrypt32"
	set "FL=-Os -ffunction-sections -fdata-sections"
)
if not "%KIND%"=="win64" if not "%KIND%"=="wasm" set "XTRA=-pthread"
if "%KIND%"=="armv5" set "XTRA=!XTRA! -mcpu=arm926ej_s"
if "%KIND%"=="mac" set "GC=-Wl,-dead_strip -s"
if "%KIND%"=="freebsd" set "FL=!FL! -D__BSD_VISIBLE=1"
if "%KIND%"=="wasm" (
	set "EXT=.wasm"
	set "FL=!FL! -DHPWNR_NO_NET"
)
echo == %NAME%
if "%HAVEZIG%"=="0" echo FAILED: %NAME%, zig is not in PATH, see README.md& set /a BAD+=1& exit /b 0
echo build: dist\hpwnr-%NAME%%SUF%%EXT%, switches: %SWS%
echo build: compiling, the messages of the compiler follow
zig cc -target %TRIPLE% -Wno-uninitialized-const-pointer %FL% %DEFS% %OPTS% %SRC% %GC% -o dist\hpwnr-%NAME%%SUF%%EXT% %XTRA%
if errorlevel 1 (echo FAILED: %NAME%& set /a BAD+=1) else (echo build: done, dist\hpwnr-%NAME%%SUF%%EXT%& set /a OK+=1)
exit /b 0

rem aar: libhpwnr.so of the four ABIs and the Java class in one AAR (the NDK clang, 24 or higher, and a JDK)
:aar
if "!WANT: android-aar =!"=="!WANT!" exit /b 0
echo == android-aar
set "NDK=%ANDROID_NDK_HOME%"
if not defined NDK set "NDK=%ANDROID_NDK_ROOT%"
if not defined NDK (
	set "SDK=%ANDROID_HOME%"
	if not defined SDK set "SDK=%ANDROID_SDK_ROOT%"
	if not defined SDK set "SDK=%LOCALAPPDATA%\Android\Sdk"
	for /d %%d in ("!SDK!\ndk\*") do set "NDK=%%d"
)
set "TC="
for /d %%d in ("!NDK!\toolchains\llvm\prebuilt\*") do set "TC=%%d\bin"
if not defined TC echo FAILED: android-aar, the Android NDK was not found, set ANDROID_NDK_HOME, see README.md& set /a BAD+=1& exit /b 0
javac -version >nul 2>nul
if errorlevel 1 echo FAILED: android-aar, javac and jar (a JDK) are not in PATH& set /a BAD+=1& exit /b 0
set "T=%TEMP%\hpwnr_aar"
if exist "!T!" rmdir /s /q "!T!"
mkdir "!T!\cls" "!T!\aar"
for %%a in (arm64-v8a:aarch64-linux-android24 armeabi-v7a:armv7a-linux-androideabi24 x86:i686-linux-android24 x86_64:x86_64-linux-android24) do (
	for /f "tokens=1,2 delims=:" %%x in ("%%a") do call :aarabi %%x %%y
	if errorlevel 1 goto :aarfail
)
javac -Xlint:-options --release 8 -d "!T!\cls" android\Hpwnr.java
if errorlevel 1 goto :aarfail
jar cfM "!T!\aar\classes.jar" -C "!T!\cls" .
if errorlevel 1 goto :aarfail
> "!T!\aar\AndroidManifest.xml" (
	echo ^<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="io.github.omegaplexx.hpwnr"^>
	echo     ^<uses-sdk android:minSdkVersion="24"/^>
	echo ^</manifest^>
)
type nul > "!T!\aar\R.txt"
> "!T!\aar\proguard.txt" (
	echo -keepclasseswithmembernames class io.github.omegaplexx.hpwnr.Hpwnr { native ^<methods^>; }
	echo -keep interface io.github.omegaplexx.hpwnr.Hpwnr$BridgeListener { *; }
	echo -keepclassmembers class io.github.omegaplexx.hpwnr.Hpwnr { static void dispatch^(...^); }
)
jar cfM "dist\hpwnr-android%SUF%.aar" -C "!T!\aar" .
if errorlevel 1 goto :aarfail
rmdir /s /q "!T!"
echo build: done, dist\hpwnr-android%SUF%.aar
set /a OK+=1
exit /b 0
:aarfail
echo FAILED: android-aar
set /a BAD+=1
exit /b 0

rem :aarabi <abi> <target>: one libhpwnr.so, the NDK clang takes the target
:aarabi
mkdir "!T!\aar\jni\%~1"
echo build: android %~1, switches: %SWS%
"!TC!\clang.exe" --target=%~2 -Os -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -shared -fPIC -fvisibility=hidden -DHPWNR_EXPORT -DHPWNR_JNI -Dmain=hpwnr_main %DEFS% %OPTS% %SRC% android/jni.c -Wl,--gc-sections -s -Wl,-z,relro,-z,now -Wl,-soname,libhpwnr.so -Wl,-z,max-page-size=16384 -o "!T!\aar\jni\%~1\libhpwnr.so"
exit /b !errorlevel!

rem zig links the new C runtime (ucrt), which Windows 7 and 8.1 only have after an update;
rem MinGW-w64 links msvcrt.dll, which every Windows has
:mingw
echo == %NAME%
%TRIPLE% --version >nul 2>nul
if errorlevel 1 echo FAILED: %NAME%, %TRIPLE% is not in PATH, see README.md& set /a BAD+=1& exit /b 0
echo.| %TRIPLE% -dM -E -x c - 2>nul | find "#define _UCRT " >nul
if not errorlevel 1 echo FAILED: %NAME%, %TRIPLE% uses the ucrt runtime, take a MinGW-w64 with msvcrt, see README.md& set /a BAD+=1& exit /b 0
if "%KIND%"=="mingw64" set "FL=-Os -ffunction-sections -fdata-sections"
set "FL=!FL! -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2"
echo build: dist\hpwnr-%NAME%%SUF%.exe, switches: %SWS%
echo build: compiling, the messages of the compiler follow
%TRIPLE% %FL% %DEFS% %OPTS% %SRC% %GC% -Wl,--dynamicbase -Wl,--nxcompat -o dist\hpwnr-%NAME%%SUF%.exe -static -lws2_32 -ladvapi32 -lshell32 -lcrypt32
if errorlevel 1 (echo FAILED: %NAME%& set /a BAD+=1) else (echo build: done, dist\hpwnr-%NAME%%SUF%.exe& set /a OK+=1)
exit /b 0

rem keeps the window open when the script was started by a double click
:wait
echo %cmdcmdline% | find /i "%ME%" >nul
if not errorlevel 1 pause
exit /b 0
