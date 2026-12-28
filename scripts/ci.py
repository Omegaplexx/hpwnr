#!/usr/bin/env python3
"""Shared build workflow planner/driver. Inputs are data, never shell programs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

TARGETS = [line.split('\t') for line in Path(__file__).with_name('targets.tsv').read_text().splitlines()
           if line.strip() and not line.lstrip().startswith('#')]
GROUPS = {group: [name for name, _, _, g, _ in TARGETS if g == group]
          for group in ('windows', 'linux', 'macos', 'bsd', 'android')}
ZIG_TARGETS = {name: triple for name, triple, kind, _, _ in TARGETS if kind != 'android'}
ANDROID = {name: triple for name, triple, kind, _, _ in TARGETS if kind == 'android'}
SMOKE_RUNNERS = {name: runner for name, _, _, _, runner in TARGETS if runner != '-'}
NATIVE = {
    'x86_64-pc-windows-gnu': ('windows-latest', 'mingw-native', 'gcc', 'x86_64-windows-gnu'),
    'x86_64-unknown-linux-gnu': ('ubuntu-24.04', 'native', 'cc', 'x86_64-linux-gnu'),
    'x86_64-apple-darwin': ('macos-15-intel', 'native', 'cc', 'x86_64-macos'),
    'aarch64-apple-darwin': ('macos-latest', 'native', 'cc', 'aarch64-macos'),
}
NATIVE_TRIPLES = {target: values[3] for target, values in NATIVE.items()}
APPLE = {
    'ios-arm64': ('iphoneos', 'arm64', '13.0'),
    'aarch64-apple-ios': ('iphoneos', 'arm64', '13.0'),
    'ios-arm64-sim': ('iphonesimulator', 'arm64', '13.0'),
    'ios-simulator-arm64': ('iphonesimulator', 'arm64', '13.0'),
    'aarch64-apple-ios-sim': ('iphonesimulator', 'arm64', '13.0'),
    'ios-x86_64-sim': ('iphonesimulator', 'x86_64', '13.0'),
    'ios-simulator-x64': ('iphonesimulator', 'x86_64', '13.0'),
    'x86_64-apple-ios': ('iphonesimulator', 'x86_64', '13.0'),
}
IOS_ARTIFACTS = {
    ('iphoneos', 'arm64'): 'hpwnr-ios-arm64',
    ('iphonesimulator', 'arm64'): 'hpwnr-ios-arm64-sim',
    ('iphonesimulator', 'x86_64'): 'hpwnr-ios-x86_64-sim',
}
PRESETS = {'full', 'convert', 'keys', 'no-convert', 'no-keys'}
TYPES = {'executable', 'static', 'shared'}

def words(value):
    if isinstance(value, str):
        return shlex.split(value)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return value.copy()
    raise ValueError('args must be a string or an array of argument strings')

def safe_name(value):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.+-]{0,159}', value):
        raise ValueError('invalid target/artifact name: ' + repr(value))
    return value

def resolve(request, defaults):
    if isinstance(request, str):
        request = {'target': request}
    if not isinstance(request, dict):
        raise ValueError('each build must be a target string or build object')
    unknown = request.keys() - {'target', 'type', 'preset', 'args', 'name',
        'toolchain', 'runner', 'compiler', 'archiver', 'checks', 'setup', 'env', 'filename',
        'sdk', 'arch', 'deployment_target', 'zig_version', 'defaults'}
    if unknown:
        raise ValueError('unknown build fields: ' + ', '.join(sorted(unknown)))
    target = safe_name(request.get('target', ''))
    output_type = request.get('type', defaults.get('type') or 'executable')
    preset = request.get('preset', defaults.get('preset') or 'full')
    if output_type not in TYPES or preset not in PRESETS:
        raise ValueError('unsupported build type or preset')
    checks = request.get('checks', 'auto')
    if checks not in {'auto', 'none'}:
        raise ValueError('checks must be auto or none')
    setup = request.get('setup', '')
    env = request.get('env', {})
    if not isinstance(setup, str) or not isinstance(env, dict):
        raise ValueError('setup must be shell text; env must be a string map')
    if not all(isinstance(k, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', k) and isinstance(v, str) for k, v in env.items()):
        raise ValueError('env must map environment names to strings')
    use_defaults = request.get('defaults', True)
    if not isinstance(use_defaults, bool):
        raise ValueError('defaults must be a boolean')
    args = words(defaults.get('args') or '') + words(request.get('args', []))
    spec = dict(target=target, type=output_type, preset=preset, args=args, runner='ubuntu-24.04',
                toolchain='zig', compiler='', archiver='', sdk='', native_tests=False,
                triple=ZIG_TARGETS.get(target, NATIVE_TRIPLES.get(target, target)), checks=checks,
                setup=setup, env=env, zig_version=request.get('zig_version', '0.17.0'),
                arch='', deployment_target='')
    if target in NATIVE:
        spec['runner'], spec['toolchain'], spec['compiler'] = NATIVE[target][:3]
        spec['archiver'] = 'ar'
        spec['native_tests'] = True
    elif target in APPLE:
        spec.update(runner='macos-latest', toolchain='apple', sdk=APPLE[target][0])
    elif target in ANDROID:
        spec.update(toolchain='android', triple=ANDROID[target])
    elif target in ('windows-x64', 'windows-x86'):
        prefix = 'x86_64' if target.endswith('x64') else 'i686'
        spec.update(toolchain='mingw-cross', compiler=prefix+'-w64-mingw32-gcc-posix',
                    archiver=prefix+'-w64-mingw32-ar')
    for key in ('toolchain', 'runner', 'compiler', 'archiver', 'sdk', 'arch', 'deployment_target'):
        if key in request:
            if key == 'runner' and isinstance(request[key], list):
                if not request[key] or not all(isinstance(v, str) and v.strip() and '\n' not in v for v in request[key]):
                    raise ValueError('runner labels must be nonempty strings')
                spec[key] = request[key].copy()
                continue
            if not isinstance(request[key], str) or not request[key].strip() or '\n' in request[key]:
                raise ValueError('invalid ' + key)
            spec[key] = request[key]
    # A custom toolchain starts with its own compiler defaults, not a Rust alias's.
    if 'toolchain' in request:
        if 'runner' not in request:
            spec['runner'] = 'macos-latest' if request['toolchain'] == 'apple' else spec['runner']
        if 'compiler' not in request:
            spec['compiler'] = ''
        if 'archiver' not in request:
            spec['archiver'] = ''
    if spec['toolchain'] not in {'native', 'custom', 'zig', 'apple', 'android', 'mingw-native', 'mingw-cross'}:
        raise ValueError('unsupported toolchain')
    if spec['toolchain'] == 'apple' and target not in APPLE and not (spec['sdk'] and spec['arch']):
        raise ValueError('Apple builds need a named target or sdk and arch')
    if spec['toolchain'] == 'android' and target not in ANDROID:
        raise ValueError('select an android-* target for the NDK toolchain')
    if spec['toolchain'] == 'custom' and not request.get('compiler'):
        raise ValueError('custom toolchain requires compiler')
    if setup and spec['toolchain'] == 'mingw-native':
        spec['msys_setup'] = True
    else:
        spec['msys_setup'] = False
    if spec['toolchain'] == 'zig':
        spec['compiler'] = spec['compiler'] or 'zig cc -target ' + spec['triple'] + ' -Wno-uninitialized-const-pointer'
        spec['archiver'] = spec['archiver'] or 'zig ar'
    elif spec['toolchain'] not in ('apple', 'android'):
        spec['compiler'] = spec['compiler'] or 'cc'
        spec['archiver'] = spec['archiver'] or 'ar'
    wasm = 'wasm' in spec['triple']
    if use_defaults and wasm and '-DHPWNR_NO_NET' not in args:
        args.append('-DHPWNR_NO_NET')
    if use_defaults and target == 'linux-armv5':
        args.append('-mcpu=arm926ej_s')
    if use_defaults and 'freebsd' in spec['triple']:
        args.append('-D__BSD_VISIBLE=1')
    windows = 'windows' in spec['triple'] or spec['toolchain'].startswith('mingw-') or 'windows' in target
    apple = spec['toolchain'] == 'apple' or target in APPLE or any(
        word in spec['triple'] for word in ('macos', 'apple', 'ios', 'tvos', 'watchos', 'visionos'))
    if use_defaults and windows and output_type == 'executable':
        args.append('-static')
    if use_defaults and spec['toolchain'] == 'android':
        if output_type != 'static':
            args.append('-Wl,-z,max-page-size=16384')
    if output_type == 'static':
        filename = 'libhpwnr.a'
    elif output_type == 'shared':
        filename = 'hpwnr.dll' if windows else 'libhpwnr.dylib' if apple else 'libhpwnr.so'
    else:
        filename = 'hpwnr-' + target + ('.exe' if windows else '.wasm' if wasm else '')
    default_artifact = (filename if output_type == 'executable' else
                        'hpwnr-' + output_type + '-' + target + Path(filename).suffix)
    named_apple = APPLE.get(target, ('', '', ''))
    sdk = spec['sdk'] or named_apple[0]
    arch = spec['arch'] or named_apple[1]
    is_ios = target in APPLE or sdk in {'iphoneos', 'iphonesimulator'} or 'ios' in spec['triple']
    if is_ios:
        default_artifact = IOS_ARTIFACTS.get((sdk, arch), 'hpwnr-' + target) + '.a'
    artifact = request.get('name') or default_artifact
    spec.update(filename=safe_name(request.get('filename', filename)), artifact=safe_name(artifact),
                windows=windows, wasm=wasm, is_ios=is_ios)
    if not isinstance(spec['zig_version'], str) or not re.fullmatch(r'[A-Za-z0-9_.+-]+', spec['zig_version']):
        raise ValueError('invalid Zig version')
    customized = any(k in request for k in ('toolchain', 'runner', 'compiler', 'archiver', 'sdk', 'arch'))
    spec['host_native'] = not env and not setup and target in NATIVE and not customized
    # Only verified host-native, full, unmodified library APIs can run libtest.
    spec['native_tests'] = (checks == 'auto' and not env and not setup and spec['native_tests'] and preset == 'full' and not args
                            and not customized)
    spec['smoke_runner'] = (SMOKE_RUNNERS.get(target, NATIVE.get(target, ('',))[0])
                            if checks == 'auto' and not env and not setup and output_type == 'executable' and preset == 'full'
                            and not defaults.get('args')
                            and not request.get('args')
                            and not customized
                            else '')
    return spec

def plan(inputs):
    allowed = set(GROUPS) | {'all', 'target', 'builds', 'type', 'preset',
                             'args', 'source_ref', 'source_repo', 'smoke', 'draft_release'}
    unknown = inputs.keys() - allowed
    if unknown:
        raise ValueError('unknown workflow inputs: ' + ', '.join(sorted(unknown)))
    selected = [g for g in GROUPS if inputs.get('all') or inputs.get(g)]
    single = [inputs['target']] if inputs.get('target') else []
    builds = inputs.get('builds') or ''
    if bool(selected) + bool(single) + bool(builds) != 1 or len(single) > 1:
        raise ValueError('select one: platform groups, target, or builds JSON')
    defaults = dict(inputs)
    if builds:
        requests = json.loads(builds) if isinstance(builds, str) else builds
    elif single:
        requests = single
    else:
        requests = [target for group in selected for target in GROUPS[group]]
    if not isinstance(requests, list) or not 1 <= len(requests) <= 256:
        raise ValueError('builds must contain 1 to 256 requests')
    matrix = [resolve(request, defaults) for request in requests]
    names = [s['artifact'] for s in matrix]
    if len(set(n.lower() for n in names)) != len(names):
        raise ValueError('artifact names must be unique; use name for build variants')
    return matrix

def command(spec, output):
    compiler = spec['compiler']
    archiver = spec['archiver']
    if spec['toolchain'] == 'apple':
        named = APPLE.get(spec['target'], ('', '', ''))
        sdk = spec['sdk'] or named[0]
        arch = spec['arch'] or named[1]
        version = spec['deployment_target'] or named[2]
        minimum = {'iphoneos': '-miphoneos-version-min=', 'iphonesimulator': '-mios-simulator-version-min=',
                   'macosx': '-mmacosx-version-min=', 'appletvos': '-mtvos-version-min=',
                   'appletvsimulator': '-mtvos-simulator-version-min=', 'watchos': '-mwatchos-version-min=',
                   'watchsimulator': '-mwatchos-simulator-version-min='}.get(sdk)
        if version and not minimum:
            raise ValueError('pass the deployment flag through args for this SDK')
        compiler = compiler or 'xcrun --sdk ' + sdk + ' clang -arch ' + arch + (' ' + minimum + version if version else '')
        archiver = archiver or subprocess.check_output(['xcrun', '--sdk', sdk, '--find', 'ar'], text=True).strip()
    elif spec['toolchain'] == 'android':
        ndk = Path(os.environ['ANDROID_NDK_HOME'])
        bin_dir = next((ndk / 'toolchains/llvm/prebuilt').glob('*/bin'))
        compiler = compiler or (bin_dir / (spec['triple'] + '24-clang')).as_posix()
        archiver = archiver or (bin_dir / 'llvm-ar').as_posix()
    return ['sh', 'scripts/build.sh', compiler, str(output), 'preset=' + spec['preset'], *spec['args']], archiver

def execute(spec):
    stage = Path('dist') / spec['artifact']
    if stage.exists() and any(stage.iterdir()):
        raise ValueError('build output directory is not empty: ' + str(stage))
    stage.mkdir(parents=True, exist_ok=True)
    output = stage / spec['filename']
    argv, ar = command(spec, output)
    # pathlib uses backslashes with native Windows Python; POSIX shell arguments
    # need forward slashes even when the shell itself runs on Windows.
    argv[3] = output.as_posix()
    env = dict(os.environ, **spec['env'])
    env['HPWNR_BUILD'] = spec['type']
    env['AR'] = ar
    print('Build:', shlex.join(argv), flush=True)
    subprocess.run(argv, env=env, check=True)
    if spec['type'] == 'static' and spec['checks'] != 'none' and spec['target'] != 'linux-armv5':
        # An archive can be created with unresolved references: link a real consumer
        # even when the target cannot execute on this runner. Keep probes out of artifacts.
        with tempfile.TemporaryDirectory(prefix='hpwnr-consumer-') as directory:
            probe = Path(directory) / ('consumer.exe' if spec['windows'] else 'consumer.wasm' if spec['wasm'] else 'consumer')
            libraries = ['-lws2_32', '-ladvapi32', '-lshell32', '-lcrypt32'] if spec['windows'] else [] if spec['wasm'] else ['-pthread', '-lm']
            subprocess.run([*shlex.split(argv[2]), 'tests/library_smoke.c', '-Isrc/core',
                            str(output), *spec['args'], *libraries, '-o', str(probe)], env=env, check=True)
            if spec['host_native']:
                subprocess.run([str(probe.resolve())], check=True)
    elif spec['type'] == 'static' and spec['checks'] != 'none' and spec['target'] == 'linux-armv5':
        print('Skipping ARMv5 consumer link: Zig 0.17 compiler-rt requires unavailable __sync atomics for this target.',
              flush=True)
    if spec['native_tests'] and spec['type'] in ('static', 'shared'):
        link_input = str(output) + '.a' if spec['windows'] and spec['type'] == 'shared' else str(output)
        libraries = ['-static', '-lws2_32', '-ladvapi32', '-lshell32', '-lcrypt32'] if spec['windows'] else ['-pthread', '-lm']
        if spec['type'] == 'shared':
            libraries = [v for v in libraries if v != '-static']
            if not spec['windows']:
                libraries.append('-Wl,-rpath,' + str(stage.resolve()))
        for test in ('libtest', 'library_limits'):
            test_exe = stage / (test + ('.exe' if spec['windows'] else ''))
            subprocess.run([*shlex.split(spec['compiler']), 'tests/' + test + '.c', '-Isrc/core',
                            link_input, '-pthread', *libraries, '-o', str(test_exe)], env=env, check=True)
            subprocess.run([str(test_exe.resolve())], env=dict(env, HPWNR_TEST_NO_OOM='1'), check=True)
            test_exe.unlink()
    elif spec['checks'] != 'none' and spec['host_native'] and spec['type'] == 'executable':
        subprocess.run([str(output.resolve()), '-v'], check=True)
    package(spec, stage, output, argv, ar)

def package(spec, stage, output, argv, ar):
    # Always package build provenance; no library filename contains a Rust assumption.
    sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    (stage / 'target.txt').write_text(spec['target'] + '\n', encoding='utf-8')
    (stage / 'source-sha.txt').write_text(sha + '\n', encoding='utf-8')
    (stage / 'system-libraries.txt').write_text(
        'Windows: ws2_32 advapi32 shell32 crypt32; compiler stack-protector runtime as needed.\n'
        'Unix: threading/math libraries as required by the selected target/compiler.\n', encoding='utf-8')
    dirty = bool(subprocess.check_output(['git', 'status', '--porcelain', '--untracked-files=normal'], text=True).strip())
    metadata = dict(spec, command=argv, archiver=ar, source_sha=sha, source_dirty=dirty)
    (stage / 'build.json').write_text(json.dumps(metadata, indent=2) + '\n', encoding='utf-8')
    if spec['type'] != 'executable':
        shutil.copyfile('src/core/hpwnr_lib.h', stage / 'hpwnr_lib.h')
    for source, name in [('third_party/mbedtls/LICENSE', 'Mbed-TLS-LICENSE.txt'),
                         ('third_party/mbedtls/tf-psa-crypto/LICENSE', 'TF-PSA-Crypto-LICENSE.txt')]:
        if Path(source).exists():
            shutil.copyfile(source, stage / name)
    sums = ''.join(hashlib.sha256(f.read_bytes()).hexdigest() + '  ' + f.name + '\n'
                   for f in sorted(stage.iterdir()) if f.is_file() and f.name != 'SHA256SUMS')
    (stage / 'SHA256SUMS').write_text(sums, encoding='utf-8')
    raw = stage / 'raw'
    raw.mkdir()
    shutil.copyfile(output, raw / spec['artifact'])
    print('Built:', output, output.stat().st_size, 'bytes', flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=['plan', 'build'])
    args = parser.parse_args()
    if args.operation == 'plan':
        inputs = json.loads(os.environ['INPUTS'])
        matrix = plan(inputs)
        smoke = [dict(artifact=s['artifact'], filename=s['filename'], runner=s['smoke_runner'])
                 for s in matrix if s['smoke_runner']]
        values = {'matrix': json.dumps(matrix, separators=(',', ':')),
                  'smoke': json.dumps(smoke, separators=(',', ':')),
                  'release_artifacts': json.dumps([s['artifact'] for s in matrix if not s['is_ios']]),
                  'artifacts': json.dumps([s['artifact'] for s in matrix]),
                  'artifact': matrix[0]['artifact'] if len(matrix) == 1 else '',
                  'source_sha': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                  'version': re.search(r'#define VERSION "([^"]+)"', Path('src/core/version.h').read_text()).group(1)}
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as out:
            for name, value in values.items():
                out.write(name + '=' + value + '\n')
        print(json.dumps(matrix, indent=2))
    else:
        execute(json.loads(os.environ['BUILD_SPEC']))

if __name__ == '__main__':
    try:
        main()
    except (ValueError, KeyError) as error:
        sys.exit(str(error))
