#!/usr/bin/env python3
"""Check the release version of the Domain Connect edition.

The release version is ``<extension version>+pda.<upstream version>``
(``powerdnsadmin/lib/dc_version.py``). The order of releases comes from the
extension version only, so a new upstream base needs a new extension version.

    validate-dc-release.py change <base-ref>
        For a pull request: compared with <base-ref>, the extension version
        does not go down, and it goes up if the upstream version changes.

    validate-dc-release.py tag <tag>
        For a release: the tag is v<release version> of the files, and its
        extension version is greater than that of every earlier release tag
        (v*+pda.*) in the repository.
"""
import argparse
import importlib.util
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
PACKAGE = 'powerdnsadmin'


def _load_dc_version():
    path = REPO_ROOT / PACKAGE / 'lib' / 'dc_version.py'
    spec = importlib.util.spec_from_file_location('dc_version', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dc_version = _load_dc_version()


def check_change(base, head):
    """``base`` and ``head``: ``(extension version, upstream version)``;
    ``base`` is None if the base has no extension version yet. Returns a
    message; raises ValueError if the change is not allowed."""
    dc, upstream = head
    if base is None:
        return f'Extension version introduced: {dc_version.release_version(dc, upstream)}'
    base_dc, base_upstream = base
    if dc_version.core_key(dc) < dc_version.core_key(base_dc):
        raise ValueError(f'the extension version goes down from {base_dc} to {dc}')
    if upstream != base_upstream and dc == base_dc:
        major, minor, patch = dc_version.core_key(dc)
        raise ValueError(
            f'the upstream version changes from {base_upstream} to {upstream}, '
            f'but the extension version stays {dc}: a release on a new upstream '
            f'base needs a new extension version in {PACKAGE}/'
            f'{dc_version.DC_VERSION_FILE} (at least {major}.{minor}.{patch + 1})')
    return (f'Release version {dc_version.release_version(*base)} -> '
            f'{dc_version.release_version(dc, upstream)}')


def check_tag(tag, versions, earlier_tags):
    """``versions``: ``(extension version, upstream version)`` of the files;
    ``earlier_tags``: the other tags of the repository (any format). Returns
    the release version; raises ValueError if the tag is not a valid
    successor."""
    release = dc_version.release_version(*versions)
    if tag != f'v{release}':
        raise ValueError(f'the tag {tag!r} does not match the files, which give '
                         f'v{release}')
    key = dc_version.core_key(versions[0])
    for other in earlier_tags:
        parsed = dc_version.parse_release_version(other[1:]) \
            if other.startswith('v') else None
        if other == tag or parsed is None:
            continue
        other_key = dc_version.core_key(parsed[0])
        if other_key == key:
            raise ValueError(
                f'the extension version {versions[0]} is already released as '
                f'{other}: a release on another upstream base needs a new '
                f'extension version')
        if other_key > key:
            raise ValueError(
                f'{other} has a greater extension version than {versions[0]}: a '
                f'release must be greater than every earlier release')
    return release


def _git(*args):
    return subprocess.run(['git', *args], cwd=REPO_ROOT, check=True,
                          capture_output=True, text=True).stdout


def _versions_at(ref):
    """The versions in the files at a git ref; None without DC_VERSION."""
    def show(name):
        try:
            return _git('show', f'{ref}:{PACKAGE}/{name}').strip()
        except subprocess.CalledProcessError:
            return None
    dc = show(dc_version.DC_VERSION_FILE)
    if dc is None:
        return None
    return dc, show(dc_version.UPSTREAM_VERSION_FILE)


def main():
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    commands = parser.add_subparsers(dest='command', required=True)
    change = commands.add_parser('change', help='check a pull request')
    change.add_argument('base_ref')
    tag = commands.add_parser('tag', help='check a release tag')
    tag.add_argument('tag')
    args = parser.parse_args()

    try:
        versions = dc_version.read_versions(REPO_ROOT / PACKAGE)
        if args.command == 'change':
            print(check_change(_versions_at(args.base_ref), versions))
        else:
            release = check_tag(args.tag, versions, _git('tag', '--list').split())
            print(f'Release {release} is valid')
    except (RuntimeError, ValueError) as exc:
        print(f'::error::{exc}')
        sys.exit(1)


if __name__ == '__main__':
    main()
