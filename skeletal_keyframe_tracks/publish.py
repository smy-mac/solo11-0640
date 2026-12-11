"""Cooperative POSIX file publication in a caller-controlled directory."""
import fcntl
import os
from pathlib import Path
import select
import stat
from hashlib import sha256
from io import BytesIO

from .codec import CHUNK, CodecError, Output, extract, require, transfer
from .diff import (apply_diff_to_skr, build_diff, parse_diff,
                   read_all_chunked)


def open_input(path):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), 'source-type')
        return os.fdopen(fd, 'rb', buffering=0)
    except BaseException:
        os.close(fd)
        raise


def identity(info):
    return info.st_dev, info.st_ino


def source_identity(source):
    """Return ``(st_dev, st_ino)`` for a regular-file stream, else None."""
    try:
        fileno = source.fileno()
    except (AttributeError, OSError, ValueError):
        return None
    try:
        info = os.fstat(fileno)
    except OSError:
        return None
    if not stat.S_ISREG(info.st_mode):
        return None
    return identity(info)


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


def publish(mode, source, path, *, joint=None, start=None, end=None):
    require(mode in ('encode', 'decode', 'extract'), 'mode')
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
                    else:
                        result = transfer(mode, source, output)
                    staged.flush()
                    staged.seek(0)
                    if mode == 'encode':
                        verified = transfer('decode', staged)
                        require(verified == result, 'readback')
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


def publish_artifact(path, sources, produce, readback=None):
    """Atomic cooperative publication for the SKD1 write operations.

    ``sources`` are binary streams backed by regular files whose identity is
    forbidden for the output (same file or hard-link alias).  ``produce``
    receives the staging :class:`Output` and writes the final artifact; its
    return value is returned to the caller.  ``readback(staged, result)``
    runs after flush/seek and must raise on any verification failure.

    The lock/temp naming, non-blocking lock, stale staging reclamation,
    fsync-before-replace, test barrier and directory fsync all mirror
    :func:`publish` so the same crash/contention contract holds.
    """
    path = Path(path)
    prefix = '.skt-' + sha256(os.fsencode(path.name)).hexdigest()
    require(not path.name.startswith('.skt-'), 'reserved-target')
    lock_name, temp_name = prefix + '.lock', prefix + '.tmp'
    open_flags = os.O_NOFOLLOW | os.O_NONBLOCK
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        lock = os.open(lock_name, os.O_CREAT | os.O_RDWR | open_flags, 0o600,
                       dir_fd=directory)
        try:
            lock_info = os.fstat(lock)
            require(stat.S_ISREG(lock_info.st_mode) and lock_info.st_nlink == 1
                    and lock_info.st_uid == os.geteuid()
                    and lock_info.st_mode & 0o077 == 0, 'lock-type')
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise CodecError('target-busy') from error
            current = target_info(directory, path.name)
            source_ids = []
            for source in sources:
                source_id = source_identity(source)
                require(source_id is not None, 'source-type')
                source_ids.append(source_id)
            if current is not None:
                require(stat.S_ISREG(current.st_mode), 'target-type')
                current_id = identity(current)
                require(all(current_id != source_id for source_id in source_ids),
                        'same-file')
            stale = target_info(directory, temp_name)
            if stale is not None:
                require(stat.S_ISREG(stale.st_mode) and stale.st_nlink == 1
                        and stale.st_uid == os.geteuid()
                        and stale.st_mode & 0o077 == 0
                        and identity(stale) not in set(source_ids),
                        'staging-owner')
                os.unlink(temp_name, dir_fd=directory)
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | open_flags
            fd = os.open(temp_name, flags, 0o600, dir_fd=directory)
            replaced = False
            try:
                with os.fdopen(fd, 'w+b') as staged:
                    output = Output(staged)
                    result = produce(output)
                    staged.flush()
                    staged.seek(0)
                    if readback is not None:
                        readback(staged, result)
                    os.fsync(staged.fileno())
                    barrier()
                    os.replace(temp_name, path.name, src_dir_fd=directory,
                               dst_dir_fd=directory)
                    replaced = True
                    try:
                        os.fsync(directory)
                    except OSError as error:
                        raise CodecError('publication-unconfirmed') from error
                return result
            finally:
                if not replaced:
                    os.unlink(temp_name, dir_fd=directory)
        finally:
            os.close(lock)
    finally:
        os.close(directory)


def publish_diff(old_source, new_source, path):
    """Generate a SKD1 artifact from two SKT1 streams and publish it."""
    def produce(output):
        data, report = build_diff(old_source, new_source)
        for start in range(0, len(data), CHUNK):
            output.write(data[start:start + CHUNK])
        return report

    def readback(staged, result):
        data = read_all_chunked(staged)
        art = parse_diff(data)
        require(art.artifact_sha256 == result['artifact_sha256'], 'readback')
        require(len(data) == result['bytes'], 'readback')

    return publish_artifact(path, [old_source, new_source], produce, readback)


def publish_apply(diff, base_source, direction, path):
    """Apply a SKD1 artifact (bytes or stream) to a base SKT1 and publish SKT1.

    The published file is produced by the standard SKR1->SKT1 encoder and
    then fully decode-verified on the staging file before replacement.
    """
    require(direction in ('update', 'undo'), 'direction')
    if isinstance(diff, (bytes, bytearray, memoryview)):
        diff_data = bytes(diff)
        identity_sources = [base_source]
    else:
        diff_data = read_all_chunked(diff)
        identity_sources = [diff, base_source]
    art = parse_diff(diff_data)
    held = {}

    def produce(output):
        skr, _apply_report = apply_diff_to_skr(art, base_source, direction)
        encoded = transfer('encode', BytesIO(skr), output)
        held['encoded'] = encoded
        return encoded

    def readback(staged, result):
        verified = transfer('decode', staged)
        require(verified == held['encoded'], 'readback')

    result = publish_artifact(path, identity_sources, produce, readback)
    result['direction'] = direction
    result['diff_sha256'] = art.artifact_sha256
    return result
