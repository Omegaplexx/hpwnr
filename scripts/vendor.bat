@echo off
rem Downloads Mbed TLS into third_party\mbedtls (or MBEDTLS_DIR) unless it is already there.
rem MBEDTLS_TARBALL=<file> uses a local copy of the archive instead of downloading it.
setlocal
set "VER=4.3.0"
set "SHA256=1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18"
set "ROOT=%~dp0.."
if defined MBEDTLS_DIR (set "DEST=%MBEDTLS_DIR%") else set "DEST=%ROOT%\third_party\mbedtls"
if exist "%DEST%\library\ssl_tls.c" goto :found
rem nothing that is already there is deleted
if exist "%DEST%" (
	dir /b "%DEST%" 2>nul | findstr "^" >nul
	if not errorlevel 1 goto :notempty
)
set "TMPD=%TEMP%\hpwnr-mbedtls-%RANDOM%"
mkdir "%TMPD%\x"
set "ARCHIVE=%TMPD%\mbedtls.tar.bz2"
if defined MBEDTLS_TARBALL goto :local
echo Mbed TLS %VER%: downloading from github.com
curl -fsSL --retry 3 -o "%ARCHIVE%" https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-%VER%/mbedtls-%VER%.tar.bz2
if errorlevel 1 goto :nodownload
echo Mbed TLS %VER%: downloaded
goto :check

:local
set "ARCHIVE=%MBEDTLS_TARBALL%"
if not exist "%MBEDTLS_TARBALL%" goto :nofile
echo Mbed TLS %VER%: using the local archive %MBEDTLS_TARBALL%

:check
set "GOT="
for /f "skip=1 delims=" %%h in ('certutil -hashfile "%ARCHIVE%" SHA256') do if not defined GOT set "GOT=%%h"
set "GOT=%GOT: =%"
if /i not "%GOT%"=="%SHA256%" goto :badsum
echo Mbed TLS %VER%: SHA-256 is correct
tar -xjf "%ARCHIVE%" --strip-components=1 -C "%TMPD%\x" ^
 mbedtls-%VER%/include mbedtls-%VER%/library mbedtls-%VER%/LICENSE ^
 mbedtls-%VER%/tf-psa-crypto/include mbedtls-%VER%/tf-psa-crypto/core ^
 mbedtls-%VER%/tf-psa-crypto/platform mbedtls-%VER%/tf-psa-crypto/utilities ^
 mbedtls-%VER%/tf-psa-crypto/extras mbedtls-%VER%/tf-psa-crypto/dispatch ^
 mbedtls-%VER%/tf-psa-crypto/drivers/builtin mbedtls-%VER%/tf-psa-crypto/drivers/pqcp/include ^
 mbedtls-%VER%/tf-psa-crypto/LICENSE
if errorlevel 1 goto :nounpack
if exist "%DEST%" rmdir "%DEST%"
xcopy /e /i /q /y "%TMPD%\x" "%DEST%" >nul
if errorlevel 1 goto :nowrite
rmdir /s /q "%TMPD%"
echo Mbed TLS %VER%: ready in %DEST%
exit /b 0

:found
if not exist "%DEST%\tf-psa-crypto\include\psa\crypto.h" goto :incomplete
echo Mbed TLS: found in %DEST%
exit /b 0

:incomplete
echo error: Mbed TLS: %DEST% is missing the bundled TF-PSA-Crypto sources
exit /b 1

:notempty
echo error: Mbed TLS: %DEST% is not a complete Mbed TLS folder; set MBEDTLS_DIR to another folder
exit /b 1

:nodownload
echo error: Mbed TLS: the download failed, check the internet connection, or download the file yourself and set MBEDTLS_TARBALL=file
goto :fail

:nofile
echo error: Mbed TLS: MBEDTLS_TARBALL points to a missing file: %MBEDTLS_TARBALL%
goto :fail

:badsum
echo error: Mbed TLS: the checksum does not match, the file is damaged or not mbedtls-%VER%.tar.bz2
goto :fail

:nounpack
echo error: Mbed TLS: could not unpack the archive
goto :fail

:nowrite
echo error: Mbed TLS: could not write to %DEST%
goto :fail

:fail
rmdir /s /q "%TMPD%"
exit /b 1
