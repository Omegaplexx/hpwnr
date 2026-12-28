#!/usr/bin/env python3
"""Install a verified Zig release for the runner's OS and CPU."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tarfile
import zipfile


def host_key():
    cpu = {'AMD64': 'x86_64', 'amd64': 'x86_64', 'aarch64': 'aarch64',
           'arm64': 'aarch64', 'ARM64': 'aarch64'}.get(platform.machine(), platform.machine())
    system = {'Darwin': 'macos'}.get(platform.system(), platform.system().lower())
    return cpu + '-' + system


def main():
    version = os.environ.get('ZIG_VERSION', '0.17.0')
    root = Path(os.environ['RUNNER_TEMP']) / ('zig-' + version)
    root.mkdir(parents=True, exist_ok=True)
    index = root / 'index.json'
    subprocess.run(['curl', '-fsSL', '--retry', '3', '--connect-timeout', '15',
                    '--max-time', '120', 'https://ziglang.org/download/index.json',
                    '-o', str(index)], check=True)
    release = json.loads(index.read_text(encoding='utf-8'))[version][host_key()]
    archive = root / ('download.zip' if release['tarball'].endswith('.zip') else 'download.tar.xz')
    if not archive.exists() or hashlib.sha256(archive.read_bytes()).hexdigest() != release['shasum']:
        subprocess.run(['curl', '-fsSL', '--retry', '3', '--connect-timeout', '15',
                        '--max-time', '300', release['tarball'], '-o', str(archive)], check=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != release['shasum']:
        raise RuntimeError('Zig archive checksum mismatch')
    if archive.suffix == '.zip':
        with zipfile.ZipFile(archive) as package:
            package.extractall(root)
    else:
        with tarfile.open(archive) as package:
            package.extractall(root, filter='data')
    executable = 'zig.exe' if os.name == 'nt' else 'zig'
    binary = next(root.glob('*/' + executable))
    with open(os.environ['GITHUB_PATH'], 'a', encoding='utf-8') as output:
        output.write(str(binary.parent) + '\n')
    subprocess.run([str(binary), 'version'], check=True)


if __name__ == '__main__':
    main()
