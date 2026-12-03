"""Reject provider-specific symbols on the declared open runtime surface.

Pass one or more runtime/package paths explicitly; missing inputs fail closed.
Scan code, schemas, templates and dependency metadata, not prose or test evidence.
The caller must enumerate its complete shipped surface (including generated SDKs).
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import stat

PROVIDER = re.compile(r'stripe', re.IGNORECASE)
EXTENSIONS = {'.py','.pyi','.go','.rs','.js','.jsx','.ts','.tsx','.proto','.sql',
              '.json','.yaml','.yml','.toml','.jinja','.j2','.h','.hpp','.c','.cpp',
              '.kt','.kts','.java','.swift','.cs','.mod','.sum',
              '.html','.css','.sh','.service','.plist'}


def text_lines(path):
    if path.suffix and path.suffix not in EXTENSIONS:
        return ()
    flags = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0)
    with os.fdopen(os.open(path, flags), 'rb') as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(f'expected a regular file in open surface: {path}')
        if not path.suffix:
            # Installed commands can have no suffix. Skip binaries.
            if stream.read(2) != b'#!':
                return ()
            return (b'#!' + stream.read()).decode('utf-8').splitlines()
        return stream.read().decode('utf-8').splitlines()


def violations(paths):
    found = []
    for root in paths:
        if root.is_symlink():
            raise ValueError(f'symbolic link in open surface: {root}')
        if root.is_file():
            files = [root]
        elif root.is_dir():
            files = sorted(root.rglob('*'))
        else:
            raise ValueError(f'expected an existing file or directory in open surface: {root}')
        for path in files:
            if path.is_symlink():
                raise ValueError(f'symbolic link in open surface: {path}')
            if not path.is_file():
                continue
            for line, value in enumerate(text_lines(path), 1):
                if PROVIDER.search(value):
                    found.append(f'{path}:{line}: provider-specific symbol in open surface')
    return found


def checkout_paths(checkout, paths):
    roots = []
    for path in paths:
        root = path.absolute()
        if '..' in root.parts or not root.is_relative_to(checkout) or root.resolve() != root:
            raise ValueError(f'open surface must be a real path within the checkout: {path}')
        roots.append(root)
    return roots


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('paths', nargs='+', type=Path)
    args = parser.parse_args()
    try:
        checkout = Path(__file__).resolve().parents[1]
        failures = violations(checkout_paths(checkout, args.paths))
    except (ValueError, OSError, UnicodeError) as exc:
        parser.exit(2, str(exc) + '\n')
    if failures:
        parser.exit(1, '\n'.join(failures) + '\n')


if __name__ == '__main__':
    main()
