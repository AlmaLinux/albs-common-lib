"""
git_utils tests: user controlled references, paths and prefixes must never
reach a shell or be interpreted as git options.
"""

import bz2
import io
import os
import subprocess
import tarfile
import zipfile

import pytest

from albs_common_lib.utils.git_utils import (
    GitError,
    WrappedGitRepo,
    check_git_cmd_arg,
    git_checkout,
    git_commit,
    git_create_tag,
    git_push,
)

MARKER = 'pwned'
GIT_ENV = {
    'GIT_AUTHOR_NAME': 'Test',
    'GIT_AUTHOR_EMAIL': 'test@example.com',
    'GIT_COMMITTER_NAME': 'Test',
    'GIT_COMMITTER_EMAIL': 'test@example.com',
}


@pytest.fixture(autouse=True)
def git_identity(monkeypatch):
    for key, value in GIT_ENV.items():
        monkeypatch.setenv(key, value)


def git(repo_dir, *args):
    return subprocess.run(
        ['git', *args],
        cwd=repo_dir,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    ).stdout.decode()


@pytest.fixture
def repo(tmp_path):
    repo_dir = tmp_path / 'repo'
    repo_dir.mkdir()
    git(repo_dir, 'init', '-q', '-b', 'master')
    (repo_dir / 'file.txt').write_text('content\n')
    (repo_dir / 'excluded.txt').write_text('excluded\n')
    git(repo_dir, 'add', '.')
    git(repo_dir, 'commit', '-q', '-m', 'initial')
    return repo_dir


def assert_no_marker(*dirs):
    for directory in dirs:
        for root, _, files in os.walk(directory):
            assert MARKER not in files, root


def read_tar_bz2(path):
    with open(path, 'rb') as fd:
        data = bz2.decompress(fd.read())
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        return sorted(tar.getnames())


@pytest.mark.parametrize(
    'value',
    ['-x', '--upload-pack=touch pwned', '', 'a\nb', None, 1],
)
def test_check_git_cmd_arg_rejects(value):
    with pytest.raises(GitError):
        check_git_cmd_arg('reference', value)


@pytest.mark.parametrize(
    'value', ['master', 'refs/changes/01/1/1', 'a;b', 'v1.0-1', 'a$(b)']
)
def test_check_git_cmd_arg_accepts(value):
    assert check_git_cmd_arg('reference', value) == value


def test_archive_tar_bz2(repo, tmp_path):
    archive_path = tmp_path / 'pkg-1.0.tar.bz2'
    WrappedGitRepo(str(repo)).archive(
        'master', str(archive_path), prefix='pkg-1.0/'
    )
    assert read_tar_bz2(archive_path) == [
        'pkg-1.0',
        'pkg-1.0/excluded.txt',
        'pkg-1.0/file.txt',
    ]
    # no temporary files are left behind
    assert sorted(os.listdir(tmp_path)) == ['pkg-1.0.tar.bz2', 'repo']


@pytest.mark.parametrize(
    'branch',
    [
        'x;touch${IFS}pwned',
        'x|touch${IFS}pwned',
        'x$(touch${IFS}pwned)',
        'x`touch${IFS}pwned`',
        'x&&touch${IFS}pwned',
    ],
)
def test_archive_ref_is_not_shell_evaluated(repo, tmp_path, branch):
    git(repo, 'branch', branch)
    archive_path = tmp_path / 'out.tar.bz2'
    WrappedGitRepo(str(repo)).archive(branch, str(archive_path), prefix='p/')
    assert 'p/file.txt' in read_tar_bz2(archive_path)
    assert_no_marker(repo, tmp_path)


@pytest.mark.parametrize(
    'file_name',
    [
        'a$(touch pwned).tar.bz2',
        'a;touch pwned;.tar.bz2',
        'a`touch pwned`.tar.bz2',
        'a > pwned.tar.bz2',
    ],
)
def test_archive_path_is_not_shell_evaluated(repo, tmp_path, file_name):
    archive_path = tmp_path / file_name
    WrappedGitRepo(str(repo)).archive('master', str(archive_path))
    assert read_tar_bz2(archive_path) == ['excluded.txt', 'file.txt']
    assert_no_marker(repo, tmp_path)


def test_archive_prefix_is_not_shell_evaluated(repo, tmp_path):
    archive_path = tmp_path / 'out.tar.bz2'
    prefix = 'a$(touch pwned)-1;touch pwned/'
    WrappedGitRepo(str(repo)).archive(
        'master', str(archive_path), prefix=prefix
    )
    assert prefix + 'file.txt' in read_tar_bz2(archive_path)
    assert_no_marker(repo, tmp_path)


@pytest.mark.parametrize(
    'ref', ['--output=/tmp/x', '-o', '--remote=https://example.com/']
)
def test_archive_rejects_option_like_ref(repo, tmp_path, ref):
    with pytest.raises(GitError):
        WrappedGitRepo(str(repo)).archive(ref, str(tmp_path / 'out.tar.bz2'))
    assert os.listdir(tmp_path) == ['repo']


def test_archive_unknown_ref(repo, tmp_path):
    with pytest.raises(GitError):
        WrappedGitRepo(str(repo)).archive(
            'missing', str(tmp_path / 'out.tar.bz2')
        )
    assert os.listdir(tmp_path) == ['repo']


def test_archive_other_formats(repo, tmp_path):
    zip_path = tmp_path / 'out$(touch pwned).zip'
    WrappedGitRepo(str(repo)).archive(
        'master', str(zip_path), archive_format='zip', prefix='p/'
    )
    with zipfile.ZipFile(zip_path) as archive:
        assert 'p/file.txt' in archive.namelist()
    tar_path = tmp_path / 'out.tar'
    WrappedGitRepo(str(repo)).archive(
        'master', str(tar_path), archive_format='tar'
    )
    with tarfile.open(tar_path) as tar:
        assert 'file.txt' in tar.getnames()
    assert_no_marker(repo, tmp_path)


def test_archive_relative_path(repo):
    WrappedGitRepo(str(repo)).archive('master', 'out.tar.bz2')
    assert read_tar_bz2(repo / 'out.tar.bz2') == ['excluded.txt', 'file.txt']


def test_archive_exclude(repo, tmp_path):
    archive_path = tmp_path / 'a;touch pwned;.tar.bz2'
    WrappedGitRepo(str(repo)).archive(
        'master',
        str(archive_path),
        prefix='pkg-1.0/',
        exclude=['excluded.txt'],
    )
    names = read_tar_bz2(archive_path)
    assert './pkg-1.0/file.txt' in names
    assert './pkg-1.0/excluded.txt' not in names
    assert_no_marker(repo, tmp_path)


def test_fetch(repo, tmp_path):
    clone_dir = tmp_path / 'clone'
    WrappedGitRepo.clone_from(str(repo), str(clone_dir))
    git(repo, 'branch', 'x;touch${IFS}pwned')
    WrappedGitRepo(str(clone_dir)).fetch(str(repo), 'x;touch${IFS}pwned')
    assert (
        git(clone_dir, 'rev-parse', 'FETCH_HEAD').strip()
        == git(repo, 'rev-parse', 'master').strip()
    )
    assert_no_marker(repo, tmp_path)


@pytest.mark.parametrize(
    'repository, ref',
    [
        ('--upload-pack=touch pwned', 'master'),
        ('origin', '--upload-pack=touch pwned'),
    ],
)
def test_fetch_rejects_options(repo, tmp_path, repository, ref):
    with pytest.raises(GitError):
        WrappedGitRepo(str(repo)).fetch(repository, ref)
    assert_no_marker(repo, tmp_path)


def test_clone_from_option_like_url(tmp_path, monkeypatch):
    monkeypatch.setattr('albs_common_lib.utils.git_utils.time.sleep', print)
    with pytest.raises(GitError):
        WrappedGitRepo.clone_from(
            '--upload-pack=touch pwned',
            str(tmp_path / 'clone'),
            attempts=1,
        )
    assert_no_marker(tmp_path)


def test_checkout_rejects_option_like_ref(repo):
    with pytest.raises(GitError):
        git_checkout(str(repo), '--orphan=evil')
    git_checkout(str(repo), 'master')


def test_create_tag_and_commit(repo, tmp_path):
    (repo / 'file.txt').write_text('changed\n')
    message = 'msg $(touch pwned) `touch pwned` ; touch pwned "\' \\'
    git_commit(str(repo), message)
    assert git(repo, 'log', '-1', '--format=%B').strip() == message
    git_create_tag(str(repo), 'v1;touch${IFS}pwned')
    assert 'v1;touch${IFS}pwned' in git(repo, 'tag')
    with pytest.raises(GitError):
        git_create_tag(str(repo), '--delete')
    assert_no_marker(repo, tmp_path)


def test_push(repo, tmp_path):
    remote = tmp_path / 'remote.git'
    git(tmp_path, 'init', '-q', '--bare', str(remote))
    git_create_tag(str(repo), 'v1.0')
    git_push(str(repo), str(remote), tags=True)
    assert 'v1.0' in git(remote, 'tag')
    git_push(str(repo), str(remote), set_upstream=True, branch='master')
    assert (
        git(remote, 'rev-parse', 'master').strip()
        == git(repo, 'rev-parse', 'master').strip()
    )
    with pytest.raises(GitError):
        git_push(str(repo), '--receive-pack=touch pwned')
    with pytest.raises(GitError):
        git_push(str(repo), str(remote), gerrit=True, reviewers=["a',r='b"])
    assert_no_marker(repo, tmp_path)


def test_push_empty_branch_means_master(repo, tmp_path):
    remote = tmp_path / 'remote.git'
    git(tmp_path, 'init', '-q', '--bare', str(remote))
    git_push(str(repo), str(remote), set_upstream=True, branch='')
    assert (
        git(remote, 'rev-parse', 'master').strip()
        == git(repo, 'rev-parse', 'master').strip()
    )
    with pytest.raises(GitError):
        git_push(str(repo), str(remote), branch='-f')
