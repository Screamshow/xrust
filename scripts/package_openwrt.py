#!/usr/bin/env python3
"""Package released Xrust ELF binaries for OpenWrt 24/25."""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import re
import struct

ROOT = Path(__file__).resolve().parents[1]
DEPENDENCIES = ['ca-bundle', 'kmod-tun']
CONFLICTS = ['sing-box', 'sing-box-x', 'sing-box-tiny', 'sing-box-extended']
TARGETS = [
    ('aarch64', 'aarch64_generic', 2, 183),
    ('aarch64', 'aarch64_cortex-a73', 2, 183),
    ('aarch64', 'aarch64_cortex-a53', 2, 183),
    ('x86_64', 'x86_64', 2, 62),
    ('mips', 'mips_24kc', 1, 8),
    ('mipsel', 'mipsel_24kc', 1, 8),
    ('armv7', 'arm_cortex-a9_vfpv3-d16', 1, 40),
]

NATIVE_BINARY = 'usr/bin/xrust'
MINIMUM_FORKOP_MAJOR = 3
# Published 2.7.6 verifies the pinned core through this exact command before
# it installs the new Forkop backend. There is no legacy run or check path.
VERSION_HANDOFF = b"""#!/bin/sh
[ "$#" -eq 1 ] && [ "$1" = version ] || exit 1
banner="$(/usr/bin/xrust version)" || exit 1
first="${banner%%'
'*}"
case "$first" in
    'xrust version '*) version="${first#xrust version }" ;;
    *) exit 1 ;;
esac
case "$version" in ''|*[!0-9.]*) exit 1 ;; esac
printf 'sing-box version 1.14.2-rust-x.%s\\n' "$version"
"""


def validate_elf(binary, cpu, elf_class, machine, *, packed=False):
    endian = ">" if cpu == "mips" else "<"
    if (len(binary) < 52 or binary[:6] != b'\x7fELF' + bytes([elf_class, 2 if cpu == "mips" else 1]) or
            int.from_bytes(binary[18:20], 'big' if cpu == 'mips' else 'little') != machine):
        raise ValueError(f'Wrong ELF architecture: {cpu}')
    if cpu == 'armv7':
        flags = struct.unpack_from(endian + 'I', binary, 36)[0]
        if flags & 0xff000600 != 0x05000400:
            raise ValueError('ARMv7 package requires EABI5 hard-float')
    if cpu not in ('mipsel', 'mips'):
        return
    # 24Kc has no FPU: reject a valid MIPS ELF if its ABI needs one.
    flags = struct.unpack_from(endian + 'I', binary, 36)[0]
    if flags & 0xf0000000 != 0x70000000 or flags & 0xf000 != 0x1000:
        raise ValueError('MIPS package requires MIPS32r2 O32')
    if packed:
        # UPX removes section headers. The kernel reads the ABI flags from PT_MIPS_ABIFLAGS.
        offset = struct.unpack_from(endian + 'I', binary, 28)[0]
        entry_size, count = struct.unpack_from(endian + 'HH', binary, 42)
        if entry_size != 32 or offset + count * entry_size > len(binary):
            raise ValueError('Invalid packed MIPS program table')
        for index in range(count):
            kind, start, _, _, size = struct.unpack_from(endian + '5I', binary, offset + index * entry_size)
            if kind == 0x70000003 and size >= 24 and start + size <= len(binary):
                if binary[start + 2:start + 4] == bytes([32, 2]) and binary[start + 7] == 3:
                    return
        raise ValueError('Packed MIPS package requires soft-float ABI')
    offset = struct.unpack_from(endian + 'I', binary, 32)[0]
    entry_size, count, names_index = struct.unpack_from(endian + 'HHH', binary, 46)
    if entry_size != 40 or names_index >= count or offset + count * entry_size > len(binary):
        raise ValueError('Invalid MIPS section table')
    sections = [struct.unpack_from(endian + '10I', binary, offset + i * entry_size) for i in range(count)]
    names_section = sections[names_index]
    names = binary[names_section[4]:names_section[4] + names_section[5]]
    for section in sections:
        name = names[section[0]:].split(b'\0', 1)[0]
        if name == b'.MIPS.abiflags':
            data = binary[section[4]:section[4] + section[5]]
            if len(data) < 24 or data[2:4] != bytes([32, 2]) or data[7] != 3:
                raise ValueError('MIPS package requires soft-float ABI')
            return
    raise ValueError('MIPS ELF lacks ABI flags')
NATIVE_STOP = b'''#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
[ ! -x /etc/init.d/forkop-tailscale ] || /etc/init.d/forkop-tailscale stop
if [ -x /etc/init.d/forkop ] && /etc/init.d/forkop status >/dev/null 2>&1; then
    mkdir -p /var/run/forkop
    touch /var/run/forkop/rust-x-package-restart
    /etc/init.d/forkop stop || exit 1
fi
exit 0
'''
LEGACY_START = b'''#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
if [ -f /var/run/forkop/rust-x-package-restart ] && [ -x /etc/init.d/forkop ]; then
    /etc/init.d/forkop start || exit $?
    rm -f /var/run/forkop/rust-x-package-restart || exit $?
fi
if [ -f /etc/forkop-tailscale/enabled ] && [ -x /etc/init.d/forkop-tailscale ] &&
   [ "$(cat /etc/forkop/sing-box-variant 2>/dev/null)" = rust-x ]; then
    /etc/init.d/forkop-tailscale start || true
fi
exit 0
'''

NATIVE_START = b'''#!/bin/sh
[ -n "$IPKG_INSTROOT" ] && exit 0
# The native package is installed before the Forkop 3 backend during migration.
[ -f /usr/lib/forkop/xrust/binary.uc ] || exit 0
if [ -f /var/run/forkop/rust-x-package-restart ] && [ -x /etc/init.d/forkop ]; then
    /etc/init.d/forkop start || exit $?
    rm -f /var/run/forkop/rust-x-package-restart || exit $?
fi
if [ -f /etc/forkop-tailscale/enabled ] && [ -x /etc/init.d/forkop-tailscale ]; then
    /etc/init.d/forkop-tailscale start || true
fi
exit 0
'''

def package_payload(binary, metadata, legacy_layout, lite=False):
    if legacy_layout:
        metadata['configuration_baseline'] = '1.14.2'
        files = [('usr/lib/rust-x/sing-box', binary, 0o755),
                 ('usr/bin/sing-box', b'#!/bin/sh\nexec /usr/lib/rust-x/sing-box "$@"\n', 0o755)]
        for path in ['etc/init.d/sing-box', 'etc/config/sing-box']:
            mode = 0o755 if 'init.d' in path else 0o644
            files.append((path, (ROOT/'packaging/files'/path).read_bytes(), mode))
    else:
        metadata['minimum_forkop_major'] = MINIMUM_FORKOP_MAJOR
        files = [(NATIVE_BINARY, binary, 0o755)]
        if not lite:
            files.append(('usr/bin/sing-box', VERSION_HANDOFF, 0o755))
    metadata['packed'] = lite
    files.append((f"usr/share/{metadata['package']}/build.json", (json.dumps(metadata, indent=2)+'\n').encode(), 0o644))
    return files


def tar_bytes(files):
    stream = io.BytesIO()
    with gzip.GzipFile(fileobj=stream, mode='wb', mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode='w', format=tarfile.GNU_FORMAT) as tar:
            directories = {str(p) for n, _, _ in files for p in PurePosixPath(n).parents if str(p) != '.'}
            for name in sorted(directories, key=lambda n: (n.count('/'), n)):
                item = tarfile.TarInfo(name + '/'); item.type = tarfile.DIRTYPE; item.mode = 0o755
                tar.addfile(item)
            for name, data, mode in sorted(files):
                item = tarfile.TarInfo(name); item.size = len(data); item.mode = mode
                tar.addfile(item, io.BytesIO(data))
    return stream.getvalue()

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--binaries', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--apk-tool', required=True)
    p.add_argument('--version', required=True)
    p.add_argument('--revision', type=int, default=1)
    p.add_argument('--source-commit', required=True)
    p.add_argument('--legacy-layout', action='store_true',
                   help='preserve the package layout for historical unsigned binary releases')
    p.add_argument('--lite', action='store_true', help='package a UPX-packed Xrust Lite binary')
    p.add_argument('--upx', default='upx', help='UPX executable used to verify a Lite input')
    p.add_argument('--cpus', default='aarch64,x86_64,mipsel',
                   help='comma-separated subset of aarch64,x86_64,mipsel,mips,armv7 (default: %(default)s)')
    a = p.parse_args(); a.output.mkdir(parents=True, exist_ok=True)
    assets = []
    requested = a.cpus.split(',')
    if not requested or len(requested) != len(set(requested)) or set(requested) - {cpu for cpu, _, _, _ in TARGETS}:
        p.error('Invalid --cpus selection')
    if a.lite and a.legacy_layout:
        p.error('Lite requires the native layout')
    package_name = 'rust-x-lite' if a.lite else 'rust-x'
    conflicts = CONFLICTS + (['rust-x'] if a.lite else ['rust-x-lite'])
    description = 'Xrust Lite router core for Forkop X Lite' if a.lite else 'Xrust router core for Forkop'
    stop = NATIVE_STOP if not a.lite else NATIVE_STOP.replace(
        b'[ ! -x /etc/init.d/forkop-tailscale ] || /etc/init.d/forkop-tailscale stop\n', b'')
    native_start = NATIVE_START if not a.lite else NATIVE_START.split(
        b'if [ -f /etc/forkop-tailscale/enabled ]', 1)[0] + b'exit 0\n'
    if a.lite:
        for cpu in requested:
            executable = a.binaries / f'{package_name}-{cpu}-v{a.version}'
            subprocess.run([a.upx, '-t', str(executable)], check=True)
    for cpu, arch, elf_class, machine in TARGETS:
        if cpu not in requested: continue
        binary = (a.binaries / f'{package_name}-{cpu}-v{a.version}').read_bytes()
        validate_elf(binary, cpu, elf_class, machine, packed=a.lite)
        dependencies = DEPENDENCIES + (['libc', 'libgcc'] if cpu in ('mipsel', 'mips') else [])
        metadata = dict(package=package_name, version=a.version, package_revision=a.revision,
                        architecture=arch, source_commit=a.source_commit,
                        binary_bytes=len(binary), binary_sha256=hashlib.sha256(binary).hexdigest())
        files = package_payload(binary, metadata, a.legacy_layout, a.lite)
        postinst = LEGACY_START if a.legacy_layout else native_start
        provides = 'Provides: sing-box\n' if a.legacy_layout else ''
        size = sum(len(data) for _, data, _ in files)
        control = f'''Package: {package_name}
Version: {a.version}-{a.revision}
Architecture: {arch}
Installed-Size: {size}
Depends: {', '.join(dependencies)}
Conflicts: {', '.join(conflicts)}
{provides}Section: net
License: GPL-3.0-only
Maintainer: Screamshow
Source: https://github.com/Screamshow/xrust
Description: {description}
'''
        control_files = [('control', control.encode(), 0o644), ('prerm', stop, 0o755),
                         ('postinst', postinst, 0o755)]
        if a.legacy_layout:
            control_files.append(('conffiles', b'/etc/config/sing-box\n', 0o644))
        ipk = a.output/f'{package_name}_{a.version}-{a.revision}_{arch}.ipk'
        ipk.write_bytes(tar_bytes([('debian-binary', b'2.0\n', 0o644),
            ('control.tar.gz', tar_bytes(control_files), 0o644),
            ('data.tar.gz', tar_bytes(files), 0o644)]))
        apk = a.output/f'{package_name}_{a.version}-r{a.revision}_{arch}.apk'
        with tempfile.TemporaryDirectory(prefix='rust-x-package-') as temp:
            payload = Path(temp)/'payload'; payload.mkdir()
            for name, data, mode in files:
                f = payload/name; f.parent.mkdir(parents=True, exist_ok=True); f.write_bytes(data); f.chmod(mode)
            meta = payload/'lib/apk/packages'; meta.mkdir(parents=True)
            (meta/f'{package_name}.list').write_text(''.join('/'+n+'\n' for n, _, _ in files))
            if a.legacy_layout:
                for suffix in ['conffiles', 'conffiles_static']:
                    (meta/f'rust-x.{suffix}').write_text('/etc/config/sing-box\n')
            for f in [payload, *payload.rglob('*')]:
                if f.is_dir(): f.chmod(0o755)
                elif f.parent == meta: f.chmod(0o644)
                os.utime(f, (0, 0))
            cmd = [a.apk_tool, 'mkpkg', '--files', str(payload), '--output', str(apk.resolve())]
            for hook, content in [('pre-upgrade', stop), ('pre-deinstall', stop), ('post-upgrade', postinst), ('post-install', postinst)]:
                script = Path(temp)/hook
                script.write_bytes(content)
                script.chmod(0o755)
                cmd += ['-s', f'{hook}:{script}']
            fields = dict(name=package_name, version=f'{a.version}-r{a.revision}', arch=arch,
                          description=description, license='GPL-3.0-only',
                          origin=package_name, maintainer='Screamshow', url='https://github.com/Screamshow/xrust',
                          depends=' '.join(dependencies + ['!'+c for c in conflicts]))
            if a.legacy_layout:
                fields['provides'] = 'sing-box'
            for key, value in fields.items(): cmd += ['-I', f'{key}:{value}']
            if os.geteuid() == 0:
                for f in [payload, *payload.rglob('*')]: os.chown(f, 0, 0)
                subprocess.run(cmd, check=True)
            else:
                subprocess.run(['unshare', '-r', 'sh', '-c', 'chown -R 0:0 "$1"; shift; exec "$@"', 'sh', str(payload), *cmd], check=True)
        for package in [ipk, apk]:
            installed_size = size
            if package.suffix == '.apk':
                dump = subprocess.check_output([a.apk_tool, 'adbdump', str(package)], text=True)
                installed_size = int(re.search(r'^  installed-size: (\d+)$', dump, re.M).group(1))
            assets.append(dict(package=package_name, version=f'{a.version}-'+('r' if package.suffix=='.apk' else '')+str(a.revision),
                architecture=arch, format=package.suffix[1:], file=package.name,
                size=package.stat().st_size, installed_size=installed_size, binary_bytes=len(binary),
                sha256=hashlib.sha256(package.read_bytes()).hexdigest(), dependencies=dependencies))
    manifest = dict(version=a.version, binary_source_commit=a.source_commit,
                    packaging_script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                    apk_signed=False, assets=assets)
    if not a.legacy_layout:
        manifest['minimum_forkop_major'] = MINIMUM_FORKOP_MAJOR
    if a.lite:
        manifest['edition'] = 'lite'
    (a.output/'openwrt-manifest.json').write_text(json.dumps(manifest, indent=2)+'\n')
    (a.output/'OPENWRT-SHA256SUMS').write_text(''.join(f'{x["sha256"]}  {x["file"]}\n' for x in assets))

if __name__ == '__main__': main()
