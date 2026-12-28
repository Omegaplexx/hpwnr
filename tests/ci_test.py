"""Workflow request routing and generated arguments; no SDKs or network needed."""
import importlib.util
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
spec = importlib.util.spec_from_file_location('hpwnr_ci', ROOT / 'scripts/ci.py')
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


class BuildRequests(unittest.TestCase):
    def test_original_platform_groups_and_files(self):
        builds = ci.plan({'all': True})
        self.assertEqual(len(builds), sum(map(len, ci.GROUPS.values())))
        self.assertEqual(len({b['artifact'] for b in builds}), len(builds))
        by_target = {b['target']: b for b in builds}
        self.assertEqual(by_target['windows-x64']['filename'], 'hpwnr-windows-x64.exe')
        self.assertEqual(by_target['linux-x64']['triple'], 'x86_64-linux-musl')
        self.assertEqual(by_target['macos-x64']['smoke_runner'], 'macos-15-intel')
        self.assertEqual(by_target['android-arm64']['toolchain'], 'android')
        self.assertIn('-static', by_target['windows-x64']['args'])

    def test_desktop_static_contract_for_every_target(self):
        for target in ci.NATIVE:
            build, = ci.plan({'target': target, 'type': 'static'})
            self.assertEqual(build['filename'], 'libhpwnr.a')
            self.assertEqual(build['artifact'], 'hpwnr-static-' + target + '.a')
            self.assertTrue(build['native_tests'])
            self.assertFalse(build['smoke_runner'])

    def test_shared_artifact_names_keep_platform_extensions(self):
        cases = [('x86_64-pc-windows-gnu', 'hpwnr.dll'),
                 ('x86_64-unknown-linux-gnu', 'libhpwnr.so'),
                 ('x86_64-apple-darwin', 'libhpwnr.dylib')]
        for target, filename in cases:
            build, = ci.plan({'target': target, 'type': 'shared'})
            self.assertEqual(build['filename'], filename)
            self.assertTrue(build['artifact'].endswith(Path(filename).suffix))

    def test_armv5_static_build_avoids_unsupported_zig_consumer_link_probe(self):
        build, = ci.plan({'target': 'linux-armv5', 'type': 'static'})
        with tempfile.TemporaryDirectory() as directory, patch.object(ci.subprocess, 'run') as run, \
                patch.object(ci, 'package') as package, patch('builtins.print') as log:
            old = Path.cwd()
            ci.os.chdir(directory)
            try:
                ci.execute(build)
            finally:
                ci.os.chdir(old)
        run.assert_called_once()
        package.assert_called_once()
        self.assertIn('Skipping ARMv5 consumer link', log.call_args.args[0])

    def test_three_different_requests_in_one_workflow(self):
        requests = [
            {'target': 'wasm32-wasi', 'type': 'executable', 'preset': 'convert'},
            {'target': 'ios-arm64', 'type': 'static', 'preset': 'no-keys', 'args': ['-DHPWNR_NO_NET']},
            {'target': 'x86_64-pc-windows-gnu', 'type': 'static'},
        ]
        builds = ci.plan({'builds': json.dumps(requests)})
        self.assertEqual([b['type'] for b in builds], ['executable', 'static', 'static'])
        self.assertEqual(builds[0]['filename'], 'hpwnr-wasm32-wasi.wasm')
        self.assertIn('-DHPWNR_NO_NET', builds[0]['args'])
        self.assertEqual(builds[1]['runner'], 'macos-latest')
        self.assertEqual(builds[1]['sdk'], 'iphoneos')
        self.assertEqual(builds[2]['toolchain'], 'mingw-native')

    def test_flags_are_arguments_not_shell_commands(self):
        payload = '-DNAME=two -Wl,--gc-sections'
        build, = ci.plan({'target': 'x86_64-linux-musl', 'args': payload})
        argv, ar = ci.command(build, Path('dist/out'))
        self.assertIn('-DNAME=two', argv)
        self.assertEqual(ar, 'zig ar')
        self.assertFalse(build['smoke_runner'])
        quoted, = ci.plan({'target': 'x86_64-linux-musl',
                           'args': '-DNAME="two words" -Wl,--gc-sections'})
        self.assertEqual(quoted['args'][0], '-DNAME=two words')

    def test_direct_target_and_group_flags(self):
        build, = ci.plan({'target': 'mipsel-linux-musl', 'args': '-DHPWNR_NO_NET'})
        self.assertEqual(build['artifact'], 'hpwnr-mipsel-linux-musl')
        library, = ci.plan({'target': 'mipsel-linux-musl', 'type': 'static'})
        self.assertEqual(library['artifact'], 'hpwnr-static-mipsel-linux-musl.a')
        for build in ci.plan({'windows': True, 'type': 'shared', 'preset': 'convert'}):
            self.assertEqual(build['filename'], 'hpwnr.dll')
            self.assertEqual(build['preset'], 'convert')
            self.assertFalse(build['smoke_runner'])

    def test_source_repository_is_a_reusable_workflow_setting(self):
        build, = ci.plan({'target': 'x86_64-unknown-linux-gnu',
                          'source_repo': 'example/hpwnr-fork', 'source_ref': 'topic'})
        self.assertEqual(build['target'], 'x86_64-unknown-linux-gnu')

    def test_apple_device_and_simulator_commands(self):
        for target, sdk in [('ios-arm64', 'iphoneos'), ('ios-simulator-arm64', 'iphonesimulator'), ('ios-simulator-x64', 'iphonesimulator')]:
            build, = ci.plan({'target': target, 'type': 'static', 'preset': 'convert'})
            with patch.object(ci.subprocess, 'check_output', return_value='/usr/bin/ar' + chr(10)):
                argv, ar = ci.command(build, Path('dist/lib.a'))
            self.assertIn('xcrun --sdk ' + sdk + ' clang', argv[2])
            self.assertEqual(ar, '/usr/bin/ar')
            self.assertIn('preset=convert', argv)

    def test_ndk_tool_paths_come_from_installed_sdk(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / 'toolchains/llvm/prebuilt/linux-x86_64/bin'
            folder.mkdir(parents=True)
            build, = ci.plan({'target': 'android-arm64', 'type': 'shared'})
            with patch.dict(ci.os.environ, {'ANDROID_NDK_HOME': directory}):
                argv, ar = ci.command(build, Path('dist/lib.so'))
            self.assertTrue(argv[2].endswith('aarch64-linux-android24-clang'))
            self.assertTrue(ar.endswith('llvm-ar'))

    def test_invalid_or_ambiguous_requests_fail(self):
        for request in [
            {}, {'target': 'wasm', 'all': True}, {'custom_target': 'x86_64-linux-musl'},
            {'target': '../elsewhere'}, {'target': 'wasm;echo'},
            {'target': 'wasm', 'preset': 'typo'},
            {'builds': []}, {'builds': ['wasm', 'wasm']},
            {'builds': [{'target': 'wasm', 'typo': True}]},
            {'builds': [{'target': 'wasm', 'args': 9}]},
            {'builds': [{'target': 'wasm', 'checks': 'typo'}]},
        ]:
            with self.subTest(request=request), self.assertRaises(ValueError):
                ci.plan(request)

    def test_variants_get_explicit_unique_artifact_names(self):
        builds = ci.plan({'builds': [
            {'target': 'linux-x64', 'name': 'linux-full'},
            {'target': 'linux-x64', 'preset': 'convert', 'name': 'linux-convert'},
        ]})
        self.assertEqual([b['artifact'] for b in builds], ['linux-full', 'linux-convert'])

    def test_native_alias_can_use_a_different_explicit_toolchain(self):
        build, = ci.plan({'builds': [{'target': 'x86_64-unknown-linux-gnu',
                                      'toolchain': 'zig', 'type': 'static'}]})
        self.assertIn('-target x86_64-linux-gnu ', build['compiler'])
        self.assertEqual(build['archiver'], 'zig ar')
        self.assertFalse(build['native_tests'])
        self.assertFalse(build['host_native'])
        build, = ci.plan({'target': 'x86_64-windows-gnu'})
        self.assertEqual(build['filename'], 'hpwnr-x86_64-windows-gnu.exe')

    def test_checks_can_be_disabled_for_specialized_library_abis(self):
        build, = ci.plan({'builds': [{'target': 'aarch64-apple-ios', 'type': 'static', 'checks': 'none'}]})
        self.assertEqual(build['checks'], 'none')
        self.assertFalse(build['native_tests'])

    def test_arbitrary_compiler_targets_are_not_a_platform_allowlist(self):
        for target in ['mips64el-linux-muslabi64', 'riscv32-freestanding', 'loongarch64-linux-gnu', 's390x-linux-gnu']:
            build, = ci.plan({'target': target, 'type': 'static'})
            self.assertIn('-target ' + target + ' ', build['compiler'])
        for runner in ['windows-latest', 'macos-latest', 'ubuntu-24.04-arm', 'self-hosted']:
            build, = ci.plan({'builds': [{'target': 'powerpc-linux-musl', 'runner': runner}]})
            self.assertEqual(build['runner'], runner)

    def test_custom_sdk_and_build_overrides_survive_planning(self):
        request = {'target': 'custom-target', 'type': 'shared', 'toolchain': 'custom',
                   'runner': 'self-hosted', 'compiler': 'sdk-cc --target=custom', 'archiver': 'sdk-ar',
                   'setup': 'install-sdk', 'env': {'FLAGS': '-Oz', 'LDGC': '-Wl,custom'},
                   'filename': 'engine.module', 'defaults': False, 'checks': 'none'}
        build, = ci.plan({'builds': [request]})
        self.assertEqual(build['filename'], 'engine.module')
        self.assertEqual(build['setup'], 'install-sdk')
        self.assertEqual(build['env'], request['env'])
        self.assertFalse(build['args'])
        self.assertFalse(build['host_native'])
        arbitrary, = ci.plan({'builds': [{'target': 'wasm32-freestanding', 'type': 'shared',
                                         'defaults': False, 'checks': 'none'}]})
        self.assertFalse(arbitrary['args'])
        labelled, = ci.plan({'builds': [dict(request, runner=['self-hosted', 'linux', 'ARM64'])]})
        self.assertEqual(labelled['runner'], ['self-hosted', 'linux', 'ARM64'])
        windows, = ci.plan({'builds': [{'target': 'x86_64-windows-gnu',
                                       'type': 'shared'}]})
        self.assertTrue(windows['windows'])
        self.assertEqual(windows['filename'], 'hpwnr.dll')
        cross, = ci.plan({'builds': [{'target': 'aarch64-linux-gnu'}]})
        self.assertFalse(cross['host_native'])
        self.assertFalse(cross['native_tests'])
        self.assertFalse(cross['smoke_runner'])

    def test_apple_sdk_is_not_limited_to_named_ios_targets(self):
        build, = ci.plan({'builds': [{'target': 'arm64-visionos', 'type': 'static', 'toolchain': 'apple',
                                     'runner': 'macos-latest', 'sdk': 'xros', 'arch': 'arm64'}]})
        with patch.object(ci.subprocess, 'check_output', return_value='/usr/bin/ar' + chr(10)):
            argv, _ = ci.command(build, Path('out.a'))
        self.assertIn('xcrun --sdk xros clang -arch arm64', argv[2])

    def test_ios_libraries_keep_separate_unarchived_artifact_names(self):
        names = ['ios-arm64', 'ios-arm64-sim', 'ios-x86_64-sim']
        builds = ci.plan({'builds': names, 'type': 'static'})
        self.assertEqual([b['artifact'] for b in builds], ['hpwnr-' + name + '.a' for name in names])
        self.assertTrue(all(b['filename'] == 'libhpwnr.a' and b['is_ios'] for b in builds))
        self.assertTrue(all(b['runner'] == 'macos-latest' for b in builds))
        self.assertFalse(any(b['is_ios'] for b in ci.plan({'all': True})))
        for alias, canonical in [('ios-simulator-arm64', 'ios-arm64-sim'),
                                 ('aarch64-apple-ios', 'ios-arm64'),
                                 ('x86_64-apple-ios', 'ios-x86_64-sim')]:
            build, = ci.plan({'target': alias, 'type': 'static'})
            self.assertEqual(build['artifact'], 'hpwnr-' + canonical + '.a')

    def test_ios_does_not_enter_release_selection_even_when_renamed(self):
        inputs = {'builds': [{'target': 'ios-arm64', 'type': 'static', 'name': 'renamed'},
                             {'target': 'x86_64-pc-windows-gnu', 'type': 'static'}]}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'outputs'
            with patch.dict(ci.os.environ, {'INPUTS': json.dumps(inputs), 'GITHUB_OUTPUT': str(output)}), \
                    patch.object(ci.sys, 'argv', ['ci.py', 'plan']), patch('builtins.print'):
                ci.main()
            values = dict(line.split('=', 1) for line in output.read_text(encoding='utf-8').splitlines())
        self.assertEqual(json.loads(values['release_artifacts']), ['hpwnr-static-x86_64-pc-windows-gnu.a'])
        self.assertIn('renamed', json.loads(values['artifacts']))

    def test_ios_raw_upload_is_the_library_itself(self):
        build, = ci.plan({'target': 'ios-arm64-sim', 'type': 'static'})
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            output = stage / 'libhpwnr.a'
            payload = b'!<arch>\nstatic library fixture'
            output.write_bytes(payload)
            with patch('builtins.print'):
                ci.package(build, stage, output, ['compiler'], 'ar')
            raw = stage / 'raw' / 'hpwnr-ios-arm64-sim.a'
            self.assertEqual(raw.read_bytes(), payload)
            self.assertFalse(list(stage.glob('*.zip')))

    def test_regular_artifact_raw_upload_is_only_the_binary(self):
        build, = ci.plan({'target': 'x86_64-unknown-linux-gnu', 'type': 'static'})
        with tempfile.TemporaryDirectory() as directory:
            stage = Path(directory)
            output = stage / build['filename']
            payload = b'!<arch>\nstatic library fixture'
            output.write_bytes(payload)
            with patch('builtins.print'):
                ci.package(build, stage, output, ['compiler'], 'ar')
            raw = stage / 'raw' / build['artifact']
            self.assertEqual(raw.read_bytes(), payload)
            self.assertEqual([p.name for p in (stage / 'raw').iterdir()], [build['artifact']])

    def test_zig_installer_resolves_runner_cpu_and_os(self):
        spec = importlib.util.spec_from_file_location('setup_zig', Path(__file__).resolve().parents[1]/'scripts/setup_zig.py')
        setup = importlib.util.module_from_spec(spec); spec.loader.exec_module(setup)
        for os_name, cpu, key in [('Windows','AMD64','x86_64-windows'), ('Darwin','arm64','aarch64-macos'),
                                  ('Linux','aarch64','aarch64-linux'), ('Linux','x86_64','x86_64-linux'),
                                  ('FreeBSD','amd64','x86_64-freebsd')]:
            with patch.object(setup.platform, 'system', return_value=os_name), patch.object(setup.platform, 'machine', return_value=cpu):
                self.assertEqual(setup.host_key(), key)

    def test_build_environment_and_filename_reach_the_compiler(self):
        build, = ci.plan({'builds': [{'target': 'arbitrary-platform', 'type': 'shared',
            'toolchain': 'custom', 'compiler': 'sdk-cc --sysroot=sdk', 'filename': 'engine.module',
            'defaults': False, 'checks': 'none', 'env': {'FLAGS': '-Oz', 'LDGC': '-custom-link'}}]})
        old = Path.cwd()
        with tempfile.TemporaryDirectory() as directory, patch.object(ci, 'package') as package, \
                patch.object(ci.subprocess, 'run') as run:
            ci.os.chdir(directory)
            try:
                ci.execute(build)
            finally:
                ci.os.chdir(old)
        argv = run.call_args.args[0]
        env = run.call_args.kwargs['env']
        self.assertEqual(argv[2], 'sdk-cc --sysroot=sdk')
        self.assertTrue(argv[3].endswith('/engine.module'))
        self.assertEqual(env['FLAGS'], '-Oz')
        self.assertEqual(env['LDGC'], '-custom-link')
        self.assertEqual(env['HPWNR_BUILD'], 'shared')
        package.assert_called_once()

    def test_zig_installer_verifies_the_archive_before_extracting(self):
        spec = importlib.util.spec_from_file_location('setup_zig', Path(__file__).resolve().parents[1]/'scripts/setup_zig.py')
        setup = importlib.util.module_from_spec(spec); spec.loader.exec_module(setup)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)/'zig-test'; root.mkdir()
            archive = root/'download.zip'
            binary = 'zig.exe' if ci.os.name == 'nt' else 'zig'
            with zipfile.ZipFile(archive, 'w') as package:
                package.writestr('zig-test/' + binary, b'test compiler')
            output = Path(directory)/'github-path'
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            def run(argv, **unused):
                if argv[0] == 'curl' and 'index.json' in argv[-1]:
                    Path(argv[-1]).write_text(json.dumps({'test': {'host': {
                        'tarball': 'https://example.invalid/zig.zip', 'shasum': digest}}}))
            with patch.dict(setup.os.environ, {'RUNNER_TEMP': directory, 'ZIG_VERSION': 'test', 'GITHUB_PATH': str(output)}), \
                    patch.object(setup, 'host_key', return_value='host'), patch.object(setup.subprocess, 'run', side_effect=run):
                setup.main()
            self.assertEqual((root/'zig-test'/binary).read_bytes(), b'test compiler')
            self.assertIn(str(root/'zig-test'), output.read_text())


if __name__ == '__main__':
    unittest.main()
