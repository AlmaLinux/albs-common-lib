"""
rpm_utils.srpm_cpio_sha256sum and spec_parser macro validation tests.
"""

import os
import shutil
import subprocess
import textwrap

import pytest

from albs_common_lib.errors import CommandExecutionError
from albs_common_lib.utils.rpm_utils import srpm_cpio_sha256sum
from albs_common_lib.utils.spec_parser import (
    SpecParser,
    validate_macro_definitions,
)

MARKER = 'pwned'

SPEC = textwrap.dedent(
    """\
    Name: test-package
    Version: 1.0
    Release: 1%{?dist}
    Summary: Test package
    License: MIT
    Source0: %{name}-%{version}.tar.gz
    Patch0: fix.patch
    BuildArch: noarch

    %description
    Test package.

    %files
    """
)


def build_srpm(tmp_path, file_name):
    topdir = tmp_path / 'rpmbuild'
    sources = topdir / 'SOURCES'
    sources.mkdir(parents=True)
    (sources / 'test-package-1.0.tar.gz').write_bytes(b'tarball')
    (sources / 'fix.patch').write_bytes(b'patch')
    spec_path = tmp_path / 'test-package.spec'
    spec_path.write_text(SPEC)
    subprocess.run(
        [
            'rpmbuild',
            '-bs',
            '--define',
            '_topdir {0}'.format(topdir),
            str(spec_path),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    (srpm,) = (topdir / 'SRPMS').iterdir()
    target = tmp_path / file_name
    shutil.move(str(srpm), str(target))
    return target


@pytest.mark.skipif(
    not shutil.which('rpmbuild'), reason='rpmbuild is not available'
)
@pytest.mark.parametrize(
    'file_name',
    ['test.src.rpm', 'a$(touch pwned);touch pwned`touch pwned`.src.rpm'],
)
def test_srpm_cpio_sha256sum(tmp_path, file_name):
    srpm_path = build_srpm(tmp_path, file_name)
    rpm2cpio = subprocess.Popen(
        ['rpm2cpio', str(srpm_path)], stdout=subprocess.PIPE
    )
    cpio = subprocess.run(
        ['cpio', '-i', '--to-stdout', '--quiet'],
        stdin=rpm2cpio.stdout,
        stdout=subprocess.PIPE,
        check=True,
    )
    rpm2cpio.wait()
    sha256sum = subprocess.run(
        ['sha256sum'], input=cpio.stdout, stdout=subprocess.PIPE, check=True
    )
    expected = sha256sum.stdout.split()[0]
    assert srpm_cpio_sha256sum(str(srpm_path)) == expected
    assert MARKER not in os.listdir(tmp_path)
    assert MARKER not in os.listdir(os.getcwd())


def test_srpm_cpio_sha256sum_missing_file(tmp_path):
    with pytest.raises(CommandExecutionError):
        srpm_cpio_sha256sum(str(tmp_path / 'missing;touch pwned.src.rpm'))
    assert MARKER not in os.listdir(tmp_path)


@pytest.mark.parametrize(
    'macros',
    [
        {'dist': '%(touch pwned)'},
        {'dist': '%( touch pwned)'},
        {'dist': '%%(touch pwned)'},
        {'dist': '%{lua:os.execute("touch pwned")}'},
        {'dist': '%{LUA:os.execute("touch pwned")}'},
        {'dist': '%{?lua:os.execute("touch pwned")}'},
        {'dist': '%[1+1]'},
        {'dist': '%{expand:%%%{nil}(touch pwned)}'},
        {'dist': '.el9\n%define x 1'},
        {'bad name': '1'},
        {'dist': 1},
    ],
)
def test_macro_validation_rejects(tmp_path, macros):
    with pytest.raises(ValueError):
        validate_macro_definitions(macros)
    spec_path = tmp_path / 'test.spec'
    spec_path.write_text(SPEC)
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        with pytest.raises(ValueError):
            SpecParser(str(spec_path), macros)
    finally:
        os.chdir(cwd)
    assert MARKER not in os.listdir(tmp_path)


@pytest.mark.parametrize(
    'macros',
    [
        None,
        {},
        {'dist': '.el9'},
        {'dist': '%{?distprefix}.el9.alma', 'rhel': '9'},
        {'_with_tests': '--with-tests', '%_without_docs': '--without-docs'},
    ],
)
def test_macro_validation_accepts(macros):
    validate_macro_definitions(macros)


def test_spec_parser_with_definitions(tmp_path):
    spec_path = tmp_path / 'test.spec'
    spec_path.write_text(SPEC)
    parser = SpecParser(str(spec_path), {'dist': '.el9'})
    assert parser.dist_macro == '.el9'
    package = parser.source_package
    assert [source.name for source in package.sources] == [
        'test-package-1.0.tar.gz'
    ]
    assert [patch.name for patch in package.patches] == ['fix.patch']
