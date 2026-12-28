# hpwnr

A command-line tool for decrypting links and proxy subscriptions, fetching and converting Xray profiles.

## Usage

```sh
hpwnr <source> <operations> [options]
```
```sh
hpwnr v   # print version
hpwnr h   # print help
```

## Decryption

Decrypt the subscription link:

```sh
hpwnr happ://crypt5/...
hpwnr v2raytun://crypt/...
hpwnr incy://crypt1/...

# output
https://example.com/sub
```

Supported schemes:
* **Happ**
  * Links: `happ://crypt5` (salted/legacy), `crypt4`, `crypt3`, `crypt2`, `crypt`
  * Profiles: `key[01–90]`
  * Intents: `happ://add`, `happ://import`
* **v2RayTun**
  * Links: `v2raytun://crypt` (`crypt3`, `crypt4`, `key3`)
  * Intents: `v2raytun://import`
* **INCY**
  * Links: `incy://crypt1`
  * Intents: `incy://add`, `incy://import`
* **Other**
  * Crypt links wrapped in HTTPS: `https://somesite.com/?sub=happ%3A%2F%2Fcrypt5...`
  * Base64-encoded crypt links in intents: `happ://import/<crypt5-in-base64>`

## Fetch

Download subscription:

```sh
hpwnr https://example.com/sub fetch
```

Any following argument auto-enables fetch mode, even if there's  no `fetch` in the command:
* `full` - save HTTP headers with the response body
* `sb`/`mh`/`uri`/`b64` - [convert](#conversion) to the specified format
* `hwid VALUE`/`x-hwid VALUE` - send custom Hardware ID
* `ua VALUE`/`user-agent VALUE` - send custom User-Agent. Built-in values:
  * `happ` - alias for `Happ/4.13.0`. Used as default if UA is not specified
  * `v2`/`v2raytun` - alias for `v2raytun/android`
  * `incy` - alias for `INCY/4.0.3`
* `header NAME VALUE` - send custom HTTP header

```sh
hpwnr https://example.com/sub full                    # fetch full server response
hpwnr https://example.com/sub hwid 123abc             # fetch using given HWID and default UA
hpwnr https://example.com/sub hwid 123abc ua incy     # fetch using given HWID and UA
hpwnr https://example.com/sub header X-Device-Model "Pixel 8" header X-Ver-OS 15    # fetch using custom headers
```

## Conversion

Convert a remote Xray subscription or a local file:

```sh
hpwnr https://example.com/sub sb         # fetch and convert to sing-box JSON
hpwnr xray_subscription.txt mh           # convert to Mihomo YAML
hpwnr xray_subscription.txt sb uri       # convert to URIs compatible with sing-box
hpwnr xray_subscription.txt mh uri b64   # convert to URIs compatible with Mihomo, encode with Base64
```

| Argument | Format |
|---|---|
| `sb`, `sing-box`, `singbox` | sing-box-compatible JSON |
| `mh`, `mihomo` | Mihomo-compatible YAML |
| `uri` | Proxy share links |
| `b64`, `base64` | Encode with Base64 |

* `sb` and `mh` cannot be combined
* `uri` and `b64` are optional and can be combined with `sb`/`mh`
* only Xray subscriptions can be converted
* all arguments are order-independent

Not every profile can be converted. Unsupported or unrepresentable nodes will be skipped with a warning. For details, see [Happwner's conversion limitations](https://github.com/Omegaplexx/Happwner/blob/main/conversion_limitations.md).

## Bridge

A local HTTP server that fetches a subscription and returns it to requesting app:

```sh
hpwnr bridge
hpwnr server

# output
Listening on 127.0.0.1:8166
```

Choose a port, or let the OS select one:

```sh
hpwnr bridge 1234
hpwnr bridge 0
```

To make it available on the local network:

```sh
hpwnr bridge lan
hpwnr bridge lan 1234
```

Use `bridgelink` to generate a bridge URL without fetching the subscription:

```sh
hpwnr https://example.com/sub hwid 123abc sb bridgelink

# output
http://127.0.0.1:8166/url=https%3A%2F%2Fexample.com%2Fsub&hwid=123abc&f=sb
```

`bridgehost HOST` changes the host embedded in generated bridge links.

```sh
hpwnr https://example.com/sub hwid 123abc sb bridgehost 1.2.3.4 bridgelink

# output
http://1.2.3.4:8166/url=https%3A%2F%2Fexample.com%2Fsub&hwid=123abc&f=sb
```

The bridge can be stopped with Ctrl+C, SIGTERM, or by writing `stop` followed by a newline to its standard input.

## Output and files

Results are normally written to stdout or saved to file if the output is too long. Use `stdout` to force terminal output and `output FILE` to choose a filename:

```sh
hpwnr profile.json uri stdout
hpwnr profile.json sb output config.json
```

Use both to save and print the result:

```sh
hpwnr profile.json mh output config.yaml stdout
```

Warnings and errors are written to stderr. Errors produce a non-zero exit status; warnings may accompany a successful partial conversion. Automatically generated output names include the source name or domain and the selected format.



## Build

The build script is `scripts/build.sh` and takes a compiler, output path, optional preset, and compiler flags:

```sh
sh scripts/build.sh <compiler> <output> [preset=<name>] [flags]
```

The script detects the build host and selects appropriate compiler and linker flags. Use a compiler and toolchain installed for the target platform.

### Linux

```sh
sh scripts/build.sh gcc hpwnr-linux
# or
sh scripts/build.sh clang hpwnr-linux
```

### macOS

Use Apple Clang or another installed Clang toolchain:

```sh
sh scripts/build.sh clang hpwnr-macos
```

### Windows with MSYS2

Run from an MSYS2 MinGW64 shell with GCC, Bash, and Python installed:

```sh
export PATH=/usr/bin:/mingw64/bin:$PATH
sh scripts/build.sh gcc hpwnr-windows-x64.exe
```

The POSIX shell script must be invoked through MSYS2 from PowerShell, for example:

```powershell
$root = (Get-Location).Path.Replace('\','/') -replace '^([A-Za-z]):','/$1'
& 'C:\msys64\usr\bin\bash.exe' -lc "cd '$root'; export PATH=/mingw64/bin:/usr/bin:`$PATH; sh scripts/build.sh gcc hpwnr-windows-x64.exe"
```

The script adds the Windows system libraries required by the TLS certificate handling. For a cross-build, provide a compiler/toolchain configured for the target and ensure its system libraries and certificate roots are available; the script does not install a cross-toolchain.

The first full build downloads and verifies Mbed TLS 4.3.0. To use an existing copy of that release instead, set `MBEDTLS_DIR`:

```sh
MBEDTLS_DIR=/path/to/mbedtls sh scripts/build.sh gcc hpwnr
```

### Modular builds

Build profiles can omit features and their source files:

```sh
sh scripts/build.sh gcc hpwnr-convert preset=convert
sh scripts/build.sh gcc hpwnr-keys preset=keys
sh scripts/build.sh gcc hpwnr-no-network -DHPWNR_NO_NET
sh scripts/build.sh gcc hpwnr-mihomo preset=convert -DHPWNR_NO_SINGBOX -DHPWNR_NO_URI
sh scripts/build.sh gcc hpwnr-singbox preset=convert -DHPWNR_NO_MIHOMO -DHPWNR_NO_URI
```

Put the preset immediately after the output path. Without a preset the build includes all features.

The GitHub Actions `build` workflow accepts platform groups, a target triple or a JSON build matrix. It can be called from other repositories and supports output types, presets, custom compilers and SDK setup. See [BUILD_WORKFLOW.md](BUILD_WORKFLOW.md) for inputs and usage.

| Preset | Features |
|---|---|
| `full` | All features (default) |
| `convert` | URI, sing-box, Mihomo and Base64 conversion; no network or link encryption; no Mbed TLS |
| `keys` | Happ (including keyNN), v2RayTun and INCY encryption/decryption; no network or conversion |
| `no-convert` | All features except conversion |
| `no-keys` | Network and converters, without Happ (including keyNN), v2RayTun or INCY |

The `convert` preset omits certificate parsing and verification through Mbed TLS. Nodes requiring those checks are refused when their settings cannot be verified. Use `preset=no-keys -DHPWNR_NO_NET` to retain certificate validation without networking or link encryption.

| Define | Disabled feature |
|---|---|
| `HPWNR_NO_NET` | Fetching, TLS, and bridge support |
| `HPWNR_NO_BRIDGE` | HTTP bridge |
| `HPWNR_NO_URI` | URI conversion |
| `HPWNR_NO_SINGBOX` | sing-box conversion |
| `HPWNR_NO_MIHOMO` | Mihomo conversion |
| `HPWNR_NO_BASE64` | Base64 conversion and input unwrapping |
| `HPWNR_NO_HAPP` | All Happ support: crypt/crypt2/crypt3/crypt4, crypt5, keyNN |
| `HPWNR_NO_CRYPT5` | Happ crypt5 support |
| `HPWNR_NO_CRYPT1_4` | Happ crypt/crypt2/crypt3/crypt4 support |
| `HPWNR_NO_V2RAYTUN` | v2RayTun support |
| `HPWNR_NO_INCY` | INCY support |
| `HPWNR_NO_HELP` | Embedded CLI help text |

Multiple `-D` flags can be combined with a preset. Disabling Base64 also disables networking, URI output and link encryption because they require it. The resulting binary's `-h` output identifies features omitted from that build.

PSL is always included when networking is enabled. Path handling follows the compiler's target platform automatically, including cross-builds. The former PSL/path override switches are removed. Derived `HPWNR_CFG_*` macros select shared sources and cryptographic dependencies internally and are not user configuration.

Test builds can use `-DHPWNR_TESTING` with `HPWNR_TEST_WIN_PATHS`, `HPWNR_TEST_CONNECT_MS`, `HPWNR_TEST_READ_MS`, `HPWNR_TEST_BRIDGE_HEAD_MS`, or `HPWNR_TEST_BRIDGE_FETCH_MS`. These overrides are rejected unless `HPWNR_TESTING` is set; normal builds use fixed timeouts. Library callers retain the runtime timeout settings in `hpwnr_settings`.

### Library and JNI builds

For a static library (including the selected Mbed TLS objects), use:

```sh
HPWNR_BUILD=static AR=ar sh scripts/build.sh gcc dist/libhpwnr.a
```

Use `HPWNR_BUILD=shared` for a shared library. Both modes accept the same presets and flags. The public C API is `src/core/hpwnr_lib.h`; match the consumer's architecture, ABI and runtime. Add `-DHPWNR_JNI` for Android JNI (API 24+).

## Tests

Run the tests from the `tests` directory. Available suites cover CLI behavior, HTTP fetching, proxies, bridge behavior, module selection, and build rules. For example:

```sh
python rules.py ../hpwnr
python clitest.py ../hpwnr
python httptest.py ../hpwnr
python proxytest.py ../hpwnr
python bridgetest.py ../hpwnr
python modules.py
```

Some suites require Python packages such as `cryptography` and local network access for their test servers.

## Encryption

These commands are mainly useful for compatibility testing and debugging. Examples:

```sh
# Happ
hpwnr https://example.com/sub happ            # happ://crypt5/...
hpwnr https://example.com/sub happ crypt4     # happ://crypt4/...
hpwnr https://example.com/sub crypt3          # happ://crypt3/...

# v2RayTun
hpwnr https://example.com/sub v2              # v2raytun://crypt/ with crypt3 scheme
hpwnr https://example.com/sub v2 crypt4       # v2raytun://crypt/ with crypt4 scheme
hpwnr https://example.com/sub v2raytun key3   # v2raytun://crypt/ with key3 scheme

# INCY
hpwnr https://example.com/sub incy                     # incy://crypt1/...
hpwnr https://example.com/sub incy name "Crappy VPN"   # incy://crypt1/ with provider name
```

The `key01`–`key90` words encrypt subscription text using AES-128-GCM. `decrypt` works with encrypted files, or text. A specific key can be supplied when decrypting:

```sh
hpwnr subscription.txt key03
hpwnr encrypted_with_key03.txt decrypt          # try key03, else all known keys
hpwnr encrypted_with_key03.txt decrypt key07    # try key07 only
```

When no key is specified, the program may try the available keys and recognize Base64-wrapped input.

## Third-party software

Full network builds use [Mbed TLS](https://github.com/Mbed-TLS/mbedtls) 4.3.0 (Apache-2.0). See the source tree and included third-party notices for licensing details.
