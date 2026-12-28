"""Source manifests must produce identical compiler paths with LF and CRLF."""
from pathlib import Path
import os
import shutil
import subprocess
import tempfile
import unittest


class SourceManifest(unittest.TestCase):
    def test_crlf_manifest_never_adds_carriage_returns_to_source_paths(self):
        root = Path(__file__).resolve().parents[1]
        shell = shutil.which('sh')
        if shell is None and Path('C:/msys64/usr/bin/sh.exe').is_file():
            shell = 'C:/msys64/usr/bin/sh.exe'
        if shell is None:
            self.skipTest('POSIX shell is unavailable')
        env = os.environ.copy()
        env['PATH'] = os.path.dirname(shell) + os.pathsep + env.get('PATH', '')
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory)
            (fixture / 'scripts').mkdir()
            (fixture / 'src/core').mkdir(parents=True)
            (fixture / 'src/core/example.c').write_text('')
            for script in ['sources.sh', 'options.sh']:
                text = (root / 'scripts' / script).read_text()
                (fixture / 'scripts' / script).write_bytes(text.encode())
            outputs = []
            for newline in [b'\n', b'\r\n']:
                manifest = newline.join([b'# fixture', b'', b'base platform/platform.c',
                                         b'base,net library/tls.c', b''])
                (fixture / 'scripts/mbedtls_sources.txt').write_bytes(manifest)
                result = subprocess.run([shell, 'scripts/sources.sh'], cwd=fixture,
                                        env=env, capture_output=True, check=True)
                self.assertNotIn(b'\r', result.stdout)
                self.assertIn(b'/platform/platform.c\n', result.stdout)
                self.assertIn(b'/library/tls.c\n', result.stdout)
                outputs.append(result.stdout)
            self.assertEqual(*outputs)


if __name__ == '__main__':
    unittest.main()
