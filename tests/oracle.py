"""Independent array interpretation for trusted conformance fixtures."""
import hashlib
import struct
import zlib


def raw_bytes(bones, tracks):
    output = bytearray(b'SKR1' + struct.pack('<H', len(bones)))
    for joint, parent in bones:
        output += struct.pack('<II', joint, parent)
    for frames in tracks:
        output += struct.pack('<I', len(frames))
        for tick, translation, rotation in frames:
            output += struct.pack('<qB', tick, (translation is not None) + 2*(rotation is not None))
            if translation is not None:
                output += struct.pack('<iii', *translation)
            if rotation is not None:
                output += struct.pack('<hhhh', *rotation)
    return bytes(output)


def read_raw(data):
    assert data[:4] == b'SKR1'
    n = int.from_bytes(data[4:6], 'little')
    bones = list(struct.iter_unpack('<II', data[6:6+8*n]))
    p = 6+8*n
    tracks = []
    for _ in bones:
        count, = struct.unpack_from('<I', data, p)
        p += 4
        frames = []
        for _ in range(count):
            tick, mask = struct.unpack_from('<qB', data, p)
            p += 9
            t = r = None
            if mask & 1:
                t = struct.unpack_from('<iii', data, p)
                p += 12
            if mask & 2:
                r = struct.unpack_from('<hhhh', data, p)
                p += 8
            frames.append((tick, t, r))
        tracks.append(frames)
    assert p == len(data)
    return bones, tracks


def interval(data, joint, lo, hi):
    bones, tracks = read_raw(data)
    return raw_bytes(bones, [[f for f in frames if lo <= f[0] < hi] if bone[0] == joint else []
                             for bone, frames in zip(bones, tracks)])


def read_pack(data):
    assert data[:4] == b'SKT1'
    bones_n, ticks_n, ext_n = struct.unpack_from('<HIH', data, 4)
    bones = list(struct.iter_unpack('<II', data[12:12+8*bones_n]))
    p = 12+8*bones_n

    def number(buf, i):
        digits = []
        while buf[i] >= 128:
            digits.append(buf[i] - 128)
            i += 1
        digits.append(buf[i])
        return sum(digit * 128**j for j, digit in enumerate(digits)), i+1

    times = []
    if ticks_n:
        times.append(struct.unpack_from('<q', data, p)[0])
        p += 8
        for _ in range(ticks_n-1):
            gap, p = number(data, p)
            times.append(times[-1]+gap)
    p += ext_n
    metadata = data[:p]
    tracks = {joint: [] for joint, _ in bones}
    entries = {joint: [] for joint, _ in bones}
    while data[p:p+1] == b'B':
        joint, idx, n, size = struct.unpack_from('<IHHI', data, p+1)
        end = p+13+size
        assert idx == len(entries[joint])
        assert zlib.crc32(data[p:end]) == struct.unpack_from('<I', data, end)[0]
        sections = []
        i = p+13
        for _ in range(3):
            length = int.from_bytes(data[i:i+2], 'little')
            sections.append(data[i+2:i+2+length])
            i += 2+length
        assert i == end
        time, presence, values = sections
        indices = []
        i = 0
        while i < len(time):
            gap, i = number(time, i)
            indices.append((indices[-1] if indices else 0) + gap)
        assert len(indices) == n
        masks = [(presence[j//4] // 4**(j % 4)) % 4 for j in range(n)]
        last = [0, 0, 0, 0, 0, 0, 32767]
        frames = []
        i = 0
        while i < len(values):
            run, i = number(values, i)
            mask = masks[len(frames)]
            assert masks[len(frames):len(frames)+run] == [mask]*run
            selected = ([0, 1, 2] if mask & 1 else []) + ([3, 4, 5, 6] if mask & 2 else [])
            for j in selected:
                u, i = number(values, i)
                last[j] += u//2 if u % 2 == 0 else -(u//2)-1
            for j in indices[len(frames):len(frames)+run]:
                frames.append((times[j], tuple(last[:3]) if mask & 1 else None,
                               tuple(last[3:]) if mask & 2 else None))
        assert len(frames) == n
        tracks[joint].extend(frames)
        entries[joint].append((p, end+4-p, n, frames[0][0], frames[-1][0]))
        p = end+4
    directory = b'D' + b''.join(struct.pack('<IH', len(tracks[j]), len(entries[j])) + b''.join(
        struct.pack('<QIHqq', *entry) for entry in entries[j]) for j, _ in bones)
    footer = struct.pack('<4sQI', b'SKTE', p, len(directory))
    assert data[p:-64] == directory+footer
    assert hashlib.sha256(metadata+directory+footer).digest() == data[-64:-32]
    assert hashlib.sha256(data[:-32]).digest() == data[-32:]
    return raw_bytes(bones, list(tracks.values()))
