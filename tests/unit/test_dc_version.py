"""Release version of the Domain Connect edition and its release check."""
import importlib.util
from pathlib import Path

import pytest

from powerdnsadmin.lib import dc_version

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / '.github' / 'scripts' / 'validate-dc-release.py'


@pytest.fixture(scope='module')
def check():
    spec = importlib.util.spec_from_file_location('validate_dc_release', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_package_has_a_release_version():
    dc, upstream = dc_version.read_versions(REPO_ROOT / 'powerdnsadmin')
    assert dc_version.read_release_version(REPO_ROOT / 'powerdnsadmin') == \
        f'{dc}+pda.{upstream}'
    assert upstream == (REPO_ROOT / 'powerdnsadmin' / 'VERSION').read_text().strip()


def test_release_version_is_semver_with_the_upstream_version_as_build_metadata():
    assert dc_version.release_version('1.0.0', '2026.08.1') == '1.0.0+pda.2026.08.1'
    assert dc_version.parse_release_version('1.10.0+pda.2026.08.1') == \
        ('1.10.0', '2026.08.1')


@pytest.mark.parametrize('dc', ['1.0', '01.0.0', '1.0.0-rc.1', 'v1.0.0', ''])
def test_the_extension_version_must_be_major_minor_patch(dc):
    with pytest.raises(ValueError):
        dc_version.release_version(dc, '2026.08.1')


@pytest.mark.parametrize('version', ['1.0.0', '1.0.0+2026.08.1', '1.0+pda.2026.08.1',
                                     '1.0.0+pda.', 'v1.0.0+pda.2026.08.1'])
def test_other_versions_are_not_release_versions(version):
    assert dc_version.parse_release_version(version) is None


def test_extension_versions_compare_numerically():
    assert dc_version.core_key('1.10.0') > dc_version.core_key('1.9.3')


def test_unreadable_or_invalid_extension_version(tmp_path):
    (tmp_path / 'VERSION').write_text('2026.08.1\n')
    with pytest.raises(RuntimeError):
        dc_version.read_versions(tmp_path)
    (tmp_path / 'DC_VERSION').write_text('1.0\n')
    with pytest.raises(RuntimeError):
        dc_version.read_versions(tmp_path)
    (tmp_path / 'DC_VERSION').write_text('1.2.3\n')
    assert dc_version.read_versions(tmp_path) == ('1.2.3', '2026.08.1')


# Pull requests

@pytest.mark.parametrize('base, head', [
    (None, ('1.0.0', '2026.08.1')),                 # introduced
    (('1.0.0', '2026.08.1'), ('1.0.0', '2026.08.1')),  # no version change
    (('1.0.0', '2026.08.1'), ('1.1.0', '2026.08.1')),  # extension release
    (('1.0.0', '2026.08.1'), ('1.0.1', '2026.09.1')),  # upstream update, bumped
])
def test_allowed_version_changes(check, base, head):
    assert check.check_change(base, head)


def test_an_upstream_update_needs_a_new_extension_version(check):
    with pytest.raises(ValueError, match=r'at least 1\.0\.1'):
        check.check_change(('1.0.0', '2026.08.1'), ('1.0.0', '2026.09.1'))


def test_the_extension_version_does_not_go_down(check):
    with pytest.raises(ValueError, match='goes down'):
        check.check_change(('1.2.0', '2026.08.1'), ('1.1.9', '2026.09.1'))


# Release tags

TAGS = ['v0.2.4-dev-domainconnect_v9', 'v1.0.0+pda.2026.08.1', 'v1.0.1+pda.2026.09.1']


def test_a_release_tag_greater_than_every_earlier_release(check):
    assert check.check_tag('v1.1.0+pda.2026.09.1', ('1.1.0', '2026.09.1'), TAGS) == \
        '1.1.0+pda.2026.09.1'
    # the tag itself may already be in the list
    assert check.check_tag('v1.1.0+pda.2026.09.1', ('1.1.0', '2026.09.1'),
                           TAGS + ['v1.1.0+pda.2026.09.1'])
    assert check.check_tag('v1.0.0+pda.2026.08.1', ('1.0.0', '2026.08.1'), TAGS[:2])


def test_the_tag_must_match_the_files(check):
    with pytest.raises(ValueError, match='does not match'):
        check.check_tag('v1.1.0+pda.2026.08.1', ('1.1.0', '2026.09.1'), TAGS)
    with pytest.raises(ValueError, match='does not match'):
        check.check_tag('v2026.09.1', ('1.1.0', '2026.09.1'), TAGS)


def test_an_extension_version_is_released_only_once(check):
    # the same extension version on a new upstream base is not a successor
    with pytest.raises(ValueError, match='already released as v1.0.1'):
        check.check_tag('v1.0.1+pda.2026.10.1', ('1.0.1', '2026.10.1'), TAGS)


def test_a_release_must_be_greater_than_earlier_releases(check):
    with pytest.raises(ValueError, match='greater extension version'):
        check.check_tag('v1.0.0+pda.2026.10.1', ('1.0.0', '2026.10.1'), TAGS[2:])

