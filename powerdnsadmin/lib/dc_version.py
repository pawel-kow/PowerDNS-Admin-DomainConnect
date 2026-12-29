"""Release version of the Domain Connect edition of PowerDNS-Admin.

The version is ``<extension version>+pda.<upstream version>``, for example
``1.0.0+pda.2026.08.1``: valid Semantic Versioning, where

- the extension version (``MAJOR.MINOR.PATCH``, file ``DC_VERSION``) is the
  version of this edition and decides the order of releases;
- the upstream version (file ``VERSION``, upstream PowerDNS-Admin's release)
  is build metadata: it records which upstream release the edition is based
  on, and does not take part in the order.

A release on a new upstream base therefore needs a new extension version
(at least a PATCH bump). ``.github/scripts/validate-dc-release.py`` checks
this for pull requests and release tags.

Only the standard library is used, so that the release check can load this
file without installing the application.
"""
import re
from pathlib import Path

DC_VERSION_FILE = 'DC_VERSION'
UPSTREAM_VERSION_FILE = 'VERSION'
UPSTREAM_PREFIX = 'pda'

# MAJOR.MINOR.PATCH without leading zeros (Semantic Versioning 2.0.0)
_CORE = r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)'
# dot-separated build metadata identifiers; leading zeros are allowed
_BUILD = r'[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*'
CORE_PATTERN = re.compile(_CORE)
BUILD_PATTERN = re.compile(_BUILD)
RELEASE_PATTERN = re.compile(
    rf'(?P<core>{_CORE})\+{UPSTREAM_PREFIX}\.(?P<upstream>{_BUILD})')


def core_key(core):
    """``'1.10.0'`` -> ``(1, 10, 0)``, for comparing extension versions."""
    if not CORE_PATTERN.fullmatch(core):
        raise ValueError(f'not a MAJOR.MINOR.PATCH version: {core!r}')
    return tuple(int(part) for part in core.split('.'))


def release_version(dc_version, upstream_version):
    """The release version of an extension version on an upstream version."""
    core_key(dc_version)
    if not BUILD_PATTERN.fullmatch(upstream_version):
        raise ValueError('the upstream version must consist of dot-separated '
                         f'letters, digits and hyphens: {upstream_version!r}')
    return f'{dc_version}+{UPSTREAM_PREFIX}.{upstream_version}'


def parse_release_version(version):
    """``'1.0.0+pda.2026.08.1'`` -> ``('1.0.0', '2026.08.1')``; None if it is
    not a release version of this edition."""
    match = RELEASE_PATTERN.fullmatch(version)
    return (match['core'], match['upstream']) if match else None


def _read(path):
    try:
        value = Path(path).read_text(encoding='utf-8').strip()
    except OSError as exc:
        raise RuntimeError(f'Unable to read {path}') from exc
    if not value:
        raise RuntimeError(f'{path} is empty')
    return value


def read_versions(package_root):
    """``(extension version, upstream version)`` from the ``DC_VERSION`` and
    ``VERSION`` files of the ``powerdnsadmin`` package."""
    root = Path(package_root).resolve()
    dc_version = _read(root / DC_VERSION_FILE)
    try:
        core_key(dc_version)
    except ValueError as exc:
        raise RuntimeError(f'{root / DC_VERSION_FILE}: {exc}') from exc
    return dc_version, _read(root / UPSTREAM_VERSION_FILE)


def read_release_version(package_root):
    """The release version, e.g. ``1.0.0+pda.2026.08.1``."""
    return release_version(*read_versions(package_root))
