"""Cooperative POSIX file publication in a caller-controlled directory."""
import fcntl
import os
from pathlib import Path
import select
import stat
from hashlib import sha256

from .codec import CHUNK, CodecError, Output, extract, require, sample, transfer


def identity(info):
    return info.st_dev, info.st_ino


def target_info(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def barrier():
    setting = os.environ.get('SKT_TEST_BARRIER')
    if setting is not None:
        notify, release = map(int, setting.split(','))
        os.set_blocking(notify, False)
        os.set_blocking(release, False)
        require(os.write(notify, b'!') == 1, 'barrier-notify')
        ready, _, _ = select.select([release], [], [], 15)
        require(ready and os.read(release, 1) == b'+', 'barrier-timeout')


def publish(mode, source, path, *, joint=None, start=None, end=None, joints=None, ticks=None):
    require(mode in ('encode', 'decode', 'extract', 'sample'), 'mode')
    path = Path(path)
    prefix = '.skt-' + sha256(os.fsencode(path.name)).hexdigest()
    require(not path.name.startswith('.skt-'), 'reserved-target')
    lock_name, temp_name = prefix + '.lock', prefix + '.tmp'
    open_flags = os.O_NOFOLLOW | os.O_NONBLOCK
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        lock = os.open(lock_name, os.O_CREAT | os.O_RDWR | open_flags, 0o600, dir_fd=directory)
        try:
            lock_info = os.fstat(lock)
            require(stat.S_ISREG(lock_info.st_mode) and lock_info.st_nlink == 1
                    and lock_info.st_uid == os.geteuid() and lock_info.st_mode & 0o077 == 0,
                    'lock-type')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise CodecError('target-busy') from error
            current = target_info(directory, path.name)
            source_info = os.fstat(source.fileno())
            if current is not None:
                require(stat.S_ISREG(current.st_mode), 'target-type')
                require(identity(current) != identity(source_info), 'same-file')
            stale = target_info(directory, temp_name)
            if stale is not None:
                require(stat.S_ISREG(stale.st_mode) and stale.st_nlink == 1
                        and stale.st_uid == os.geteuid() and stale.st_mode & 0o077 == 0
                        and identity(stale) != identity(source_info), 'staging-owner')
                os.unlink(temp_name, dir_fd=directory)
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | open_flags
            fd = os.open(temp_name, flags, 0o600, dir_fd=directory)
            replaced = False
            try:
                with os.fdopen(fd, 'w+b') as staged:
                    output = Output(staged)
                    if mode == 'extract':
                        require(stat.S_ISREG(source_info.st_mode), 'source-type')
                        result = extract(source, joint, start, end, output)
                    elif mode == 'sample':
                        require(stat.S_ISREG(source_info.st_mode), 'source-type')
                        result = sample(source, joints, ticks, output)
                    else:
                        result = transfer(mode, source, output)
                    staged.flush()
                    staged.seek(0)
                    if mode in ('encode', 'sample'):
                        verified = transfer('decode', staged)
                        if mode == 'encode':
                            require(verified == result, 'readback')
                        else:
                            require(verified['raw_sha256'] == result['raw_sha256']
                                    and verified['joints'] == result['joints']
                                    and verified['frames'] == result['frames'], 'readback')
                    else:
                        readback = Output(None)
                        while data := staged.read(CHUNK):
                            readback.write(data)
                        require(readback.size == output.size and readback.hash.digest() == output.hash.digest(),
                                'readback')
                    os.fsync(staged.fileno())
                    barrier()
                    os.replace(temp_name, path.name, src_dir_fd=directory, dst_dir_fd=directory)
                    replaced = True
                    try:
                        os.fsync(directory)
                    except OSError as error:
                        raise CodecError('publication-unconfirmed') from error
            finally:
                if not replaced:
                    os.unlink(temp_name, dir_fd=directory)
            return result
        finally:
            os.close(lock)
    finally:
        os.close(directory)
