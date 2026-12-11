"""Independent stdlib-only interpreter for the public SKD1 format.

This module deliberately does NOT import ``skeletal_keyframe_tracks.diff``:
it parses the artifact bytes from the format specification alone and applies
the script to an oracle SKR1 representation from :mod:`oracle`.  It is the
cross-check used by ``tests/test_diff.py`` (and can be reused by external
verifiers).
"""
import hashlib
import struct
import zlib

DIFF_MAGIC = b'SKD1'
TAG_KEEP, TAG_EDIT, TAG_DROP, TAG_ADD = 1, 2, 3, 4
ROOT = 0xffffffff


class DiffOracleError(AssertionError):
    pass


def uleb(buf, i):
    value = 0
    shift = 0
    start = i
    for _ in range(10):
        if i >= len(buf):
            raise DiffOracleError('truncated uleb')
        byte = buf[i]
        i += 1
        value |= (byte & 0x7f) << shift
        if byte < 128:
            if shift and byte == 0:
                raise DiffOracleError('non-canonical uleb')
            return value, i
        shift += 7
    raise DiffOracleError('uleb too long')


def zigzag(buf, i):
    raw, i = uleb(buf, i)
    return (raw >> 1) ^ -(raw & 1), i


def components(buf, i, channel):
    if channel == 0:
        values = struct.unpack_from('<iii', buf, i)
        i += 12
        for v in values:
            assert -(1 << 31) <= v < (1 << 31)
    else:
        values = struct.unpack_from('<hhhh', buf, i)
        i += 8
        for v in values:
            assert -32768 <= v < 32768
    return tuple(values), i


def full_frame(buf, i):
    tick, mask = struct.unpack_from('<qB', buf, i)
    i += 9
    assert mask < 4
    translation = rotation = None
    if mask & 1:
        translation, i = components(buf, i, 0)
    if mask & 2:
        rotation, i = components(buf, i, 1)
    return (tick, translation, rotation), i


def read_diff(data):
    """Parse and integrity-check a SKD1 artifact; return a plain structure."""
    assert isinstance(data, (bytes, bytearray))
    data = bytes(data)
    assert len(data) <= 16 << 20, 'diff too large'
    assert data[:4] == DIFF_MAGIC, 'bad magic'
    version, flags = data[4], data[5]
    assert version == 1 and flags == 0
    n = struct.unpack_from('<H', data, 6)[0]
    assert n <= 256
    p = 8
    bones = []
    parents = {}
    for _ in range(n):
        joint, parent = struct.unpack_from('<II', data, p)
        p += 8
        assert joint < ROOT and (not bones or joint > bones[-1][0])
        bones.append((joint, parent))
        parents[joint] = parent
    for joint, parent in bones:
        assert parent == ROOT or parent in parents
        seen = {joint}
        while parent != ROOT:
            assert parent not in seen and len(seen) <= 32
            seen.add(parent)
            parent = parents.get(parent, ROOT)
    old_sha = data[p:p + 32]
    new_sha = data[p + 32:p + 64]
    p += 64
    body_len = struct.unpack_from('<I', data, p)[0]
    p += 4
    header_end = p
    crc_at = header_end + body_len
    assert len(data) == crc_at + 4 + 32, 'length mismatch'
    body = data[header_end:crc_at]
    assert struct.unpack_from('<I', data, crc_at)[0] == zlib.crc32(body) & 0xffffffff
    digest_at = crc_at + 4
    assert data[digest_at:digest_at + 32] == hashlib.sha256(data[:digest_at]).digest()

    sections = []
    bp = 0
    for _ in range(n):
        old_count, new_count, step_count = struct.unpack_from('<IIH', body, bp)
        bp += 10
        assert old_count <= 8192 and new_count <= 8192
        steps = []
        for _ in range(step_count):
            tag = body[bp]
            bp += 1
            if tag == TAG_KEEP:
                count, bp = uleb(body, bp)
                assert count > 0
                steps.append(('keep', count))
            elif tag == TAG_EDIT:
                tick_old, bp = zigzag(body, bp)
                tick_new, bp = zigzag(body, bp)
                mask_old, mask_new = body[bp], body[bp + 1]
                bp += 2
                assert mask_old < 4 and mask_new < 4
                bitmap = body[bp]
                bp += 1
                assert bitmap & ~3 == 0
                channels = {}
                for channel in range(2):
                    if not (bitmap & (1 << channel)):
                        assert ((mask_old >> channel) & 1) == ((mask_new >> channel) & 1)
                        continue
                    old_present = bool(mask_old & (1 << channel))
                    new_present = bool(mask_new & (1 << channel))
                    assert old_present or new_present
                    old_components = new_components = None
                    if old_present:
                        old_components, bp = components(body, bp, channel)
                    if new_present:
                        new_components, bp = components(body, bp, channel)
                    if old_present and new_present:
                        assert old_components != new_components
                    channels[channel] = (old_components, new_components)
                steps.append(('edit', tick_old, tick_new, mask_old, mask_new, channels))
            elif tag == TAG_DROP:
                frame, bp = full_frame(body, bp)
                steps.append(('drop', frame))
            elif tag == TAG_ADD:
                frame, bp = full_frame(body, bp)
                steps.append(('add', frame))
            else:
                raise DiffOracleError(f'unknown tag {tag}')
        oc = nc = 0
        for step in steps:
            kind = step[0]
            if kind == 'keep':
                oc += step[1]
                nc += step[1]
            elif kind == 'edit':
                oc += 1
                nc += 1
            elif kind == 'drop':
                oc += 1
            else:
                nc += 1
        assert (oc, nc) == (old_count, new_count), 'script counts'
        sections.append((old_count, new_count, steps))
    assert bp == len(body), 'body tail'
    return dict(bones=bones, old_sha=old_sha, new_sha=new_sha, sections=sections,
                sha256=hashlib.sha256(data).hexdigest())


def _mask_of(frame):
    tick, translation, rotation = frame
    return (translation is not None) + 2 * (rotation is not None)


def _component(frame, channel):
    _tick, translation, rotation = frame
    if channel == 0:
        return translation if translation is not None else (0, 0, 0)
    return rotation if rotation is not None else (0, 0, 0, 32767)


def apply_diff_oracle(diff, base_tracks, direction):
    """Apply a parsed diff to oracle tracks ``[(tick,t,r), ...]``.

    Returns the resulting oracle track list (same triple representation).
    """
    assert direction in ('update', 'undo')
    update = direction == 'update'
    result_tracks = []
    for section, base in zip(diff['sections'], base_tracks):
        old_count, new_count, steps = section
        assert len(base) == (old_count if update else new_count)
        cursor = 0
        out = []
        for step in steps:
            kind = step[0]
            if kind == 'keep':
                count = step[1]
                assert cursor + count <= len(base)
                out.extend(base[cursor:cursor + count])
                cursor += count
            elif kind == 'edit':
                _e, ot, nt, om, nm, channels = step
                bf = base[cursor]
                bm = _mask_of(bf)
                if update:
                    assert bf[0] == ot and bm == om
                    for c, (oc, _nc) in channels.items():
                        if om & (1 << c):
                            assert _component(bf, c) == oc
                    tick, mask = nt, nm
                    new_frame = [tick, None, None]
                    for c in range(2):
                        if mask & (1 << c):
                            block = channels.get(c)
                            comps = block[1] if block is not None else _component(bf, c)
                            new_frame[1 if c == 0 else 2] = comps
                    out.append(tuple(new_frame))
                else:
                    assert bf[0] == nt and bm == nm
                    for c, (_oc, nc) in channels.items():
                        if nm & (1 << c):
                            assert _component(bf, c) == nc
                    tick, mask = ot, om
                    old_frame = [tick, None, None]
                    for c in range(2):
                        if mask & (1 << c):
                            block = channels.get(c)
                            comps = block[0] if block is not None else _component(bf, c)
                            old_frame[1 if c == 0 else 2] = comps
                    out.append(tuple(old_frame))
                cursor += 1
            elif kind == 'drop':
                stored = step[1]
                if update:
                    assert base[cursor] == stored
                    cursor += 1
                else:
                    out.append(stored)
            else:  # add
                stored = step[1]
                if update:
                    out.append(stored)
                else:
                    assert base[cursor] == stored
                    cursor += 1
        assert cursor == len(base)
        result_tracks.append(out)
    return result_tracks


def reseal(data, mutate_body=None, mutate_header=None):
    """Recompute SKD1 CRC+SHA after optional byte mutations."""
    data = bytearray(data)
    joint_count = struct.unpack_from('<H', data, 6)[0]
    length_offset = 8 + 8 * joint_count + 64
    body_len = struct.unpack_from('<I', data, length_offset)[0]
    header_end = length_offset + 4
    if mutate_header is not None:
        mutate_header(data)
    if mutate_body is not None:
        mutate_body(data, header_end, body_len)
    crc_at = header_end + body_len
    struct.pack_into('<I', data, crc_at,
                     zlib.crc32(bytes(data[header_end:crc_at])) & 0xffffffff)
    digest_at = crc_at + 4
    data[digest_at:digest_at + 32] = hashlib.sha256(
        bytes(data[:digest_at])).digest()
    return bytes(data)
