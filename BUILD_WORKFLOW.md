# Reusable build workflow

Call `build` from another repository to build hpwnr without copying its scripts. Artifacts appear in the caller's workflow run. Examples below use English field names from the manual **Run workflow** form and the reusable workflow API.

## Input rules

Choose exactly one way to select builds:

- Platform groups: any combination of `windows`, `linux`, `macos`, `bsd`, `android`, or `all` for every listed group.
- `target`: one named target or compiler triple.
- `builds`: a JSON array of target strings or build objects.

Do not combine groups with `target` or `builds`, or fill both `target` and `builds`. The other inputs can be used with any selection method:

| Parameter | Meaning |
| --- | --- |
| `type` | Output type: `executable`, `static` or `shared` |
| `preset` | Feature preset: `full`, `convert`, `keys`, `no-convert` or `no-keys` |
| `args` | Extra compiler/linker flags; per-build flags are appended to common flags |
| `smoke` | Run executable smoke jobs on matching runners (default: `true`) |

The workflow's `args` input is a shell-quoted string; inside `builds`, it also accepts an array of argument strings. Prefer arrays when an argument contains spaces. `builds` must be valid JSON: double quotes, no comments or trailing commas. The YAML `builds: |` examples below can be pasted into the manual form using only the JSON array.

`source_ref` selects the source branch, tag or commit. A manual run uses its selected repository/commit unless overridden. Reusable calls default to `Omegaplexx/hpwnr@main`; `source_repo` is available only to reusable callers. The `uses: ...@main` suffix selects the workflow version, independently of the source revision. Pin both to reviewed commits for reproducible releases.

## Available targets

| Platform | Architectures and target names |
| --- | --- |
| Windows | x86-64 `windows-x64`, x86 `windows-x86`, ARM64 `windows-arm64` |
| Linux | x86-64 `linux-x64`, x86 `linux-x86`, ARM64 `linux-arm64`, ARM `linux-arm`, ARMv5 `linux-armv5`, RISC-V 64 `linux-riscv64`, s390x `linux-s390x`, PowerPC 64 LE `linux-ppc64le`, LoongArch 64 `linux-loong64` |
| macOS | Intel x86-64 `macos-x64`, Apple Silicon ARM64 `macos-arm64` |
| BSD | FreeBSD x86-64/ARM64, NetBSD x86-64/ARM64, OpenBSD x86-64: `freebsd-x64`, `freebsd-arm64`, `netbsd-x64`, `netbsd-arm64`, `openbsd-x64` |
| Android | ARM64 `android-arm64`, ARM `android-arm`, x86-64 `android-x64`, x86 `android-x86` |
| WebAssembly | WASI wasm32 `wasm` |
| iOS | Device ARM64 `ios-arm64`; simulator ARM64 `ios-arm64-sim` or x86-64 `ios-x86_64-sim` (request by target; requires macOS/Xcode) |

Named groups and triples are recorded in `scripts/targets.tsv`. A direct Zig target normally has the form `architecture-os-abi`, for example `mipsel-linux-musl`; it is passed to `zig cc -target`. Some targets omit the ABI. The four aliases `x86_64-pc-windows-gnu`, `x86_64-unknown-linux-gnu`, `x86_64-apple-darwin` and `aarch64-apple-darwin` instead select native compilers and matching Windows/Linux/macOS runners.

A recognized triple does not guarantee that hpwnr or the required libc/SDK supports that platform. Console and bare-metal targets may require porting, not just different flags.

## Examples: basic builds

Example 1 is a complete caller workflow. Later examples replace its `jobs.hpwnr` entry unless stated otherwise. Do not add `runs-on` or `steps` to a job that calls a reusable workflow; use a build item's `runner` or a separate job.

### 1. Build one executable from another repository

Save as `.github/workflows/hpwnr.yml` in the caller repository:

```yaml
name: Build hpwnr
on:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  hpwnr:
    uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
    with:
      source_repo: Omegaplexx/hpwnr
      source_ref: main
      target: linux-x64
      type: executable
      preset: full
```

**Expected result:** a full x86-64 Linux/musl executable uploaded as `hpwnr-linux-x64`, followed by a Linux smoke test. No checkout step is needed in the caller.

### 2. Build several platform groups with common flags

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    windows: true
    linux: true
    type: executable
    preset: full
    args: -DHPWNR_NO_NET
```

**Expected result:** executables for every architecture in both groups: Windows x64, x86 and ARM64, plus Linux x64, x86, ARM64, ARM, ARMv5, RISC-V 64, s390x, ppc64le and LoongArch 64 (currently 12 binaries in total). Each target produces a separate artifact, all without networking. Custom flags disable the standard executable smoke jobs; this is a build check, not a full test run.

### 3. Build native desktop libraries

```yaml
hpwnr:
  strategy:
    fail-fast: false
    matrix:
      target:
        - x86_64-pc-windows-gnu
        - x86_64-unknown-linux-gnu
        - x86_64-apple-darwin
        - aarch64-apple-darwin
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    target: ${{ matrix.target }}
    type: static
    preset: full
```

**Expected result:** four `hpwnr-static-<target>.a` artifacts, built on matching runners with native library checks. Use `type: shared` for `.dll`, `.so` and `.dylib` output instead. `static` means a library archive, not a statically linked CLI executable.

### 4. Try several extra Zig targets

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    type: executable
    preset: full
    builds: |
      ["mipsel-linux-musl", "mips64el-linux-muslabi64", "powerpc-linux-musl"]
```

**Expected result:** three independent cross-build attempts on Ubuntu, with artifacts named `hpwnr-<target>` if successful. These targets have no configured execution smoke test; successful linking does not prove they run on the destination system.

## Examples: per-build settings

### 5. Build several variants of the same target

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    type: executable
    preset: full
    args: -DHPWNR_NO_HELP
    builds: |
      [
        {
          "target": "linux-x64",
          "name": "hpwnr-linux-full"
        },
        {
          "target": "linux-x64",
          "type": "static",
          "preset": "convert",
          "args": ["-DHPWNR_NO_MIHOMO"],
          "name": "hpwnr-linux-convert.a"
        },
        {
          "target": "android-arm64",
          "type": "shared",
          "name": "hpwnr-android-arm64.so"
        }
      ]
```

**Expected result:** `hpwnr-linux-full` is an executable without embedded help; `hpwnr-linux-convert.a` is a converter-only static library without Mihomo or help; `hpwnr-android-arm64.so` is an Android ARM64 C API library built with the automatically installed NDK (not a JNI/AAR package). Common flags apply to all three builds; item flags are appended. `name` is the artifact name and the uploaded filename; it must be unique (case-insensitively).

### 6. Build a router executable with Zig

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    builds: |
      [
        {
          "target": "mipsel-linux-musl",
          "toolchain": "zig",
          "type": "executable",
          "args": ["-DHPWNR_NO_NET", "-DHPWNR_NO_HELP"],
          "name": "hpwnr-router-mipsel"
        }
      ]
```

**Expected result:** Zig is installed and invoked with `-target mipsel-linux-musl`; an executable without networking or embedded help is uploaded as `hpwnr-router-mipsel`. No edit to `targets.tsv` is needed.

### 7. Install and select a custom cross compiler

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    builds: |
      [
        {
          "target": "aarch64-linux-gnu",
          "type": "static",
          "preset": "full",
          "toolchain": "custom",
          "compiler": "aarch64-linux-gnu-gcc",
          "archiver": "aarch64-linux-gnu-ar",
          "runner": "ubuntu-24.04",
          "setup": "sudo apt-get update && sudo apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu",
          "name": "hpwnr-board-aarch64.a"
        }
      ]
```

**Expected result:** Ubuntu installs the GNU AArch64 toolchain, builds a static library and cross-links a small consumer to check unresolved references. The ARM program is not executed on the x86-64 runner. With `toolchain: custom`, the compiler command must select the correct architecture itself.

### 8. Select an Apple SDK and architecture explicitly

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    builds: |
      [
        {
          "target": "apple-tv-arm64",
          "type": "static",
          "preset": "convert",
          "toolchain": "apple",
          "runner": "macos-latest",
          "sdk": "appletvos",
          "arch": "arm64",
          "deployment_target": "13.0",
          "name": "hpwnr-tvos-arm64.a"
        }
      ]
```

**Expected result:** an attempt to build a converter library using `xcrun --sdk appletvos clang -arch arm64 -mtvos-version-min=13.0`, with the SDK's archiver. The runner's selected Xcode must contain the requested SDK. This is a cross-build/link check, not a tvOS device test. For standard iOS builds, prefer named targets such as `ios-arm64` and `ios-arm64-sim`.

### 9. Override optimization and linker defaults with `env`

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    builds: |
      [
        {
          "target": "linux-x64",
          "type": "executable",
          "preset": "convert",
          "env": {
            "FLAGS": "-O2 -g -fstack-protector-strong",
            "LDGC": "-Wl,--gc-sections"
          },
          "name": "hpwnr-linux-convert-debug"
        }
      ]
```

**Expected result:** a converter executable with debug information and without the default strip flag. Nonempty `FLAGS` and `LDGC` replace the build script's default compile/link flag sets; `args` only adds flags. Supply required PIC/hardening flags yourself when replacing defaults for libraries. `env` values are literal strings, not shell expressions, and affect the build/check commands, not the earlier `setup` step. `HPWNR_BUILD` and `AR` are managed by `type` and `archiver`.

### 10. Use a preinstalled SDK on a self-hosted runner

Adapt the paths and labels to your own runner; this is a template for a Linux-compatible AArch64 SDK, not a bare-metal configuration.

```yaml
hpwnr:
  uses: Omegaplexx/hpwnr/.github/workflows/build.yml@main
  with:
    builds: |
      [
        {
          "target": "aarch64-linux-gnu",
          "type": "static",
          "preset": "convert",
          "toolchain": "custom",
          "runner": ["self-hosted", "linux", "vendor-sdk"],
          "compiler": "/opt/vendor-sdk/bin/aarch64-linux-gnu-gcc --sysroot=/opt/vendor-sdk/sysroot",
          "archiver": "/opt/vendor-sdk/bin/aarch64-linux-gnu-ar",
          "setup": "test -d /opt/vendor-sdk/sysroot && test -x /opt/vendor-sdk/bin/aarch64-linux-gnu-gcc",
          "name": "hpwnr-vendor-aarch64.a"
        }
      ]
```

**Expected result:** GitHub queues the job on a runner matching every label, checks the installed SDK and builds/consumer-links the archive with that sysroot. The runner also needs Bash, Python 3 and the tools used by the build scripts. An unavailable label leaves the job queued. Platform-specific APIs may still require source changes.

## Advanced settings and checks

- `toolchain` accepts `zig`, `native`, `custom`, `apple`, `android`, `mingw-native` or `mingw-cross`. Zig/MinGW/Android selections trigger their setup steps; `native` and `custom` use available tools or your `setup`. Apple uses Xcode via `xcrun`. Android's automatic NDK selection requires an `android-*` target.
- `compiler` and `archiver` are command strings, not shell scripts. Prefer tool paths without spaces. For non-Apple/custom compilers, include target/sysroot options in `compiler` when consumer-link checks also need them.
- `setup` runs trusted Bash commands before building, in the hpwnr checkout (MSYS2 Bash for `mingw-native`). An `export` lasts only for that step; use `$GITHUB_PATH` or `$GITHUB_ENV` to persist tool paths or variables.
- Cross targets generally get compilation/link checks, not execution tests. Unmodified full native library builds get API tests; supported full executables get smoke tests. Flags, environment overrides and custom toolchains can disable those automatic runtime tests. `build` does not replace the separate `test` workflow.
- Static archives normally get a consumer-link check, except the explicitly skipped `linux-armv5` probe. Set item-level `checks: "none"` only when supplying your own validation for an incompatible SDK/ABI; a successful archive alone may still contain unresolved references.
- Item-level `defaults: false` disables planner-added platform flags (such as WASM's `HPWNR_NO_NET`), not the compiler/build script defaults. Use it only when replacing those settings explicitly.

## Download the result in another job

Add this job beside the single-target `hpwnr` job from example 1:

```yaml
use-hpwnr:
  needs: hpwnr
  runs-on: ubuntu-24.04
  steps:
    - uses: actions/download-artifact@v8
      with:
        name: ${{ needs.hpwnr.outputs.name }}
        path: native/hpwnr
    - run: |
        chmod +x native/hpwnr/hpwnr-linux-x64
        native/hpwnr/hpwnr-linux-x64 -v
```

**Expected result:** the downstream job downloads and runs the executable from the same workflow run. `name` is populated for a single build; use `names` (a JSON array) or known names for multiple builds. `source_sha` reports the resolved source commit.

Artifacts contain the output file itself, renamed to `name`, not the entire staging directory. Library headers, build metadata and Windows DLL import libraries are not uploaded by the current workflow; obtain the header from the matching source revision and arrange import-library delivery separately if needed.
