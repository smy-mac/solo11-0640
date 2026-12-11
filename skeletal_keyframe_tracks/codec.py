"""Bounded SKR1/SKT1 codecs. Events are synchronous and block-validated."""
from bisect import bisect_left, bisect_right
from hashlib import sha256
from struct import Struct, pack, unpack
from tempfile import TemporaryFile
from zlib import crc32

LIMIT = 16 << 20
CHUNK = 64 << 10
MAX_FRAMES = 131072
MAX_TRACK = 8192
MAX_TICKS = 65536
MAX_BLOCKS = 2304
MAX_GAP = (1 << 63) - 1
MIN_TICK = -(1 << 63)
ROOT = 0xffffffff
HEAD = Struct('<cIHHI')
ENTRY = Struct('<QIHqq')
TAIL = Struct('<4sQI')
TAIL_SIZE = 80
DEFAULT = ((0, 0, 0), (0, 0, 0, 32767))
CHANNELS = ('<iii', '<hhhh')
WIDTH = (32, 16)


class CodecError(ValueError):
    def __init__(self, category, offset=None):
        self.category, self.offset = category, offset
        super().__init__(category if offset is None else f'{category} at byte {offset}')


def require(condition, category, offset=None):
    if not condition:
        raise CodecError(category, offset)


def write_all(target, data):
    remaining = memoryview(data)
    while remaining:
        count = target.write(remaining)
        require(isinstance(count, int) and 0 < count <= len(remaining), 'write-progress')
        remaining = remaining[count:]


class Output:
    def __init__(self, target):
        self.target = target
        self.size = 0
        self.hash = sha256()

    def prepare(self, size):
        require(self.size + size <= LIMIT, 'output-budget')

    def write(self, data):
        self.prepare(len(data))
        if self.target is not None:
            write_all(self.target, data)
        self.size += len(data)
        self.hash.update(data)
        return len(data)


def report(raw, bones, frames, scope='full', **extra):
    return dict(scope=scope, joints=len(bones), frames=frames,
                raw_sha256=raw.hash.hexdigest(), **extra)


class Stream:
    """Parser-side exact reads, supplied by Session, with rolling wire digest."""
    def __init__(self):
        self.pos = 0
        self.bound = LIMIT
        self.wire = sha256()
        self.index = sha256()
        self.indexing = True

    def take(self, n):
        require(self.pos + n <= self.bound, 'input-budget', self.pos)
        data = (yield n) if n else b''
        self.pos += n
        self.wire.update(data)
        if self.indexing:
            self.index.update(data)
        return data

    def fields(self, fmt):
        layout = Struct(fmt)
        return unpack(fmt, (yield from self.take(layout.size)))

    def eof(self):
        yield None


def uleb(value):
    output = bytearray()
    while value >= 128:
        output.append((value & 127) | 128)
        value >>= 7
    output.append(value)
    return bytes(output)


def integer(maximum, start):
    value = 0
    for shift in range(0, max(1, maximum.bit_length()), 7):
        byte = yield 1
        value |= (byte[0] & 127) << shift
        require(value <= maximum, 'integer-range', start)
        if byte[0] < 128:
            require(not shift or byte[0], 'integer-canonical', start)
            return value
    raise CodecError('integer-range', start)


def stream_integer(source, maximum):
    parser = integer(maximum, source.pos)
    try:
        wanted = next(parser)
        while True:
            wanted = parser.send((yield from source.take(wanted)))
    except StopIteration as done:
        return done.value
    finally:
        parser.close()


class Slice:
    def __init__(self, data, start):
        self.data = data
        self.pos = start
        self.start = start

    def take(self, n):
        i = self.pos - self.start
        require(i + n <= len(self.data), 'section-length', self.pos)
        self.pos += n
        return self.data[i:i+n]

    def remaining(self):
        return self.start + len(self.data) - self.pos

    def number(self, maximum):
        return drive(integer(maximum, self.pos), self.take)


def drive(parser, read):
    try:
        wanted = next(parser)
        while True:
            wanted = parser.send(read(wanted))
    except StopIteration as done:
        return done.value
    finally:
        parser.close()


def skeleton(source, count):
    start = source.pos
    require(count <= 256, 'joint-count', 4)
    bones = []
    parents = {}
    for _ in range(count):
        offset = source.pos
        joint, parent = yield from source.fields('<II')
        require(joint < ROOT and (not bones or joint > bones[-1][0]), 'joint-id', offset)
        bones.append((joint, parent))
        parents[joint] = parent
    for i, (joint, parent) in enumerate(bones):
        offset = start + 8*i + 4
        require(parent == ROOT or parent in parents, 'parent-id', offset)
        seen = {joint}
        while parent != ROOT:
            require(parent not in seen, 'parent-cycle', offset)
            require(len(seen) <= 32, 'parent-depth', offset)
            seen.add(parent)
            parent = parents.get(parent, ROOT)
    return tuple(bones)


def bone_bytes(bones):
    return b''.join(pack('<II', *bone) for bone in bones)


def extensions(data, offset):
    count = 0

    def visit(section, depth):
        nonlocal count
        while section.remaining():
            start = section.pos
            count += 1
            require(count <= 64 and depth <= 4, 'extension-budget', start)
            tag = section.take(1)[0]
            size = unpack('<H', section.take(2))[0]
            require(tag in (1, 2), 'extension-tag', start)
            require(size <= section.remaining(), 'extension-length', start + 1)
            require(tag != 2 or (size and depth < 4), 'extension-nesting', start)
            body_offset = section.pos
            body = section.take(size)
            if tag == 2:
                visit(Slice(body, body_offset), depth + 1)

    visit(Slice(data, offset), 1)


def metadata(source):
    require((yield from source.take(4)) == b'SKT1', 'magic', 0)
    count, ticks, extra = yield from source.fields('<HIH')
    require(count <= 256, 'joint-count', 4)
    require(ticks <= MAX_TICKS, 'dictionary-count', 6)
    require(extra <= 1024, 'extension-budget', 10)
    bones = yield from skeleton(source, count)
    dictionary = []
    if ticks:
        first, = yield from source.fields('<q')
        dictionary.append(first)
        for _ in range(ticks - 1):
            start = source.pos
            gap = yield from stream_integer(source, MAX_GAP - dictionary[-1])
            require(gap > 0, 'dictionary-order', start)
            dictionary.append(dictionary[-1] + gap)
    start = source.pos
    extra = yield from source.take(extra)
    extensions(extra, start)
    source.indexing = False
    return bones, dictionary, extra


def frame_bytes(frame):
    tick, mask, values = frame
    return pack('<qB', tick, mask) + b''.join(
        pack(fmt, *values[i]) for i, fmt in enumerate(CHANNELS) if mask & (1 << i))


def check_gap(previous, tick, offset):
    if previous is not None:
        require(0 < tick - previous <= MAX_GAP, 'tick-gap', offset)


def read_frame(source, previous):
    offset = source.pos
    tick, mask = yield from source.fields('<qB')
    check_gap(previous, tick, offset)
    require(mask < 4, 'mask', offset + 8)
    values = list(DEFAULT)
    for channel, fmt in enumerate(CHANNELS):
        if mask & (1 << channel):
            values[channel] = yield from source.fields(fmt)
    return tick, mask, tuple(values)


def make_block(joint, number, frames, indices):
    positions = [indices[frame[0]] for frame in frames]
    time = uleb(positions[0]) + b''.join(uleb(b-a) for a, b in zip(positions, positions[1:]))
    presence = bytearray((len(frames) + 3)//4)
    values = bytearray()
    prediction = list(DEFAULT)
    for i, (_, mask, _) in enumerate(frames):
        presence[i//4] |= mask << (2*(i % 4))
    i = 0
    while i < len(frames):
        _, mask, pose = frames[i]
        end = i + 1
        while end < len(frames) and frames[end][1:] == (mask, pose):
            end += 1
        values.extend(uleb(end-i))
        for channel in range(2):
            if mask & (1 << channel):
                for now, old in zip(pose[channel], prediction[channel]):
                    delta = now - old
                    values.extend(uleb(2*delta if delta >= 0 else -2*delta-1))
                prediction[channel] = pose[channel]
        i = end
    payload = b''.join(pack('<H', len(part)) + part for part in (time, presence, values))
    require(len(payload) <= 4096, 'block-length')
    data = HEAD.pack(b'B', joint, number, len(frames), len(payload)) + payload
    return data + pack('<I', crc32(data))


def parse_payload(payload, start, count, dictionary, previous, used):
    body = Slice(payload, start)
    parts = []
    for _ in range(3):
        length = unpack('<H', body.take(2))[0]
        position = body.pos
        parts.append(Slice(body.take(length), position))
    require(not body.remaining(), 'payload-tail', body.pos)
    time, presence, values = parts
    ticks = []
    position = 0
    for i in range(count):
        offset = time.pos
        require(position < len(dictionary), 'dictionary-index', offset)
        step = time.number(len(dictionary) - 1 - position)
        require(not i or step > 0, 'dictionary-index', offset)
        position += step
        tick = dictionary[position]
        check_gap(previous, tick, offset)
        ticks.append(tick)
        previous = tick
        if used is not None:
            used[position] = 1
    require(not time.remaining(), 'time-tail', time.pos)
    masks = presence.take((count + 3)//4)
    require(not presence.remaining(), 'presence-length', presence.pos)
    require(not count % 4 or masks[-1] >> (2*(count % 4)) == 0,
            'presence-padding', presence.pos - 1)
    masks = [(masks[i//4] >> (2*(i % 4))) & 3 for i in range(count)]
    frames = []
    prediction = list(DEFAULT)
    last = None
    while len(frames) < count:
        i = len(frames)
        offset = values.pos
        run = values.number(count - i)
        mask = masks[i]
        require(run > 0 and all(m == mask for m in masks[i:i+run]), 'run', offset)
        pose = list(DEFAULT)
        for channel, width in enumerate(WIDTH):
            if mask & (1 << channel):
                components = []
                bound = 1 << (width - 1)
                for old in prediction[channel]:
                    field = values.pos
                    zigzag = values.number(2*((1 << width) - 1))
                    delta = (zigzag >> 1) ^ -(zigzag & 1)
                    now = old + delta
                    require(-bound <= now < bound, 'coordinate-range', field)
                    components.append(now)
                pose[channel] = prediction[channel] = tuple(components)
        signature = mask, tuple(pose)
        require(signature != last, 'run-canonical', offset)
        frames.extend((tick, *signature) for tick in ticks[i:i+run])
        last = signature
    require(not values.remaining(), 'value-tail', values.pos)
    return tuple(frames)


def read_block(source, start, joint_positions, tracks, dictionary, used, total, blocks, last_track, expected=None, previous=None):
    header = b'B' + (yield from source.take(HEAD.size - 1))
    _, joint, number, count, length = HEAD.unpack(header)
    track = joint_positions.get(joint, -1)
    require(track >= 0 and track >= last_track, 'block-joint', start + 1)
    if expected is None:
        prior = tracks[track]
        require(number == len(prior) and (not prior or prior[-1][2] == 64), 'block-number', start + 5)
        previous = prior[-1][-1] if prior else None
    else:
        require(number == expected[0], 'block-number', start + 5)
        require(count == expected[1][2], 'block-count', start + 7)
        require(HEAD.size + length + 4 == expected[1][1], 'block-length', start + 9)
    require(1 <= count <= 64 and number*64 + count <= MAX_TRACK and total + count <= MAX_FRAMES,
            'block-count', start + 7)
    require(blocks < MAX_BLOCKS, 'block-budget', start)
    require(7 + count + (count + 3)//4 <= length <= 4096, 'block-length', start + 9)
    payload = yield from source.take(length)
    checksum, = yield from source.fields('<I')
    require(checksum == crc32(payload, crc32(header)), 'block-crc', start + HEAD.size + length)
    frames = parse_payload(payload, start + HEAD.size, count, dictionary, previous, used)
    entry = start, HEAD.size + length + 4, count, frames[0][0], frames[-1][0]
    if expected is not None:
        require(entry == expected[1], 'block-directory', start)
    return track, entry, frames


def directory(source, bones, dictionary, start, body_start, actual=None):
    tracks = []
    counts = []
    total = blocks = 0
    cursor = body_start
    for track in range(len(bones)):
        field = source.pos
        count, size = yield from source.fields('<IH')
        require(count <= MAX_TRACK and total + count <= MAX_FRAMES, 'directory-count', field)
        require(size == (count + 63)//64 and blocks + size <= MAX_BLOCKS, 'directory-count', field + 4)
        if actual is not None:
            require(size == len(actual[track]), 'directory-count', field + 4)
        entries = []
        previous = None
        for i in range(size):
            field = source.pos
            entry = ENTRY.unpack((yield from source.take(ENTRY.size)))
            offset, span, frames, first, last = entry
            require(offset == cursor, 'directory-offset', field)
            require(frames == min(64, count - i*64), 'directory-count', field + 12)
            min_span = HEAD.size + 11 + frames + (frames + 3)//4
            require(min_span <= span <= HEAD.size + 4100 and cursor + span <= start,
                    'directory-span', field + 8)
            first_index = bisect_left(dictionary, first)
            last_index = bisect_left(dictionary, last)
            require(first_index < len(dictionary) and dictionary[first_index] == first,
                    'directory-tick', field + 14)
            require(last_index < len(dictionary) and dictionary[last_index] == last,
                    'directory-tick', field + 22)
            check_gap(previous, first, field + 14)
            require(last_index - first_index + 1 >= frames and last-first <= (frames-1)*MAX_GAP,
                    'directory-tick', field + 22)
            if actual is not None:
                for value, observed, delta in zip(entry, actual[track][i], (0, 8, 12, 14, 22)):
                    require(value == observed, 'directory-mismatch', field + delta)
            entries.append(entry)
            cursor += span
            previous = last
        tracks.append(entries)
        counts.append(count)
        total += count
        blocks += size
    require(cursor == start, 'directory-coverage', start)
    return tracks, counts, total


def encode_stream(source, spool, target, emit):
    require((yield from source.take(4)) == b'SKR1', 'magic', 0)
    count, = yield from source.fields('<H')
    bones = yield from skeleton(source, count)
    emit('skeleton', bones)
    ticks = set()
    counts = []
    total = 0
    for _ in bones:
        offset = source.pos
        frames, = yield from source.fields('<I')
        require(frames <= MAX_TRACK and total + frames <= MAX_FRAMES, 'frame-count', offset)
        require(source.pos + frames*9 <= LIMIT, 'input-budget', offset)
        total += frames
        counts.append(frames)
        previous = None
        for _ in range(frames):
            offset = source.pos
            frame = yield from read_frame(source, previous)
            previous = frame[0]
            require(previous in ticks or len(ticks) < MAX_TICKS, 'dictionary-count', offset)
            ticks.add(previous)
            write_all(spool, frame_bytes(frame))
    yield from source.eof()
    output = Output(target)
    index = sha256()
    header = b'SKT1' + pack('<HIH', count, len(ticks), 0) + bone_bytes(bones)
    output.write(header)
    index.update(header)
    dictionary = sorted(ticks)
    del ticks
    positions = {tick: i for i, tick in enumerate(dictionary)}
    if dictionary:
        data = pack('<q', dictionary[0])
        output.write(data)
        index.update(data)
        for a, b in zip(dictionary, dictionary[1:]):
            data = uleb(b-a)
            output.write(data)
            index.update(data)
    spool.seek(0)
    staged = Stream()
    tracks = []
    for (joint, _), count in zip(bones, counts):
        entries = []
        for i, first in enumerate(range(0, count, 64)):
            frames = [drive(read_frame(staged, None), spool.read) for _ in range(min(64, count-first))]
            data = make_block(joint, i, frames, positions)
            entries.append((output.size, len(data), len(frames), frames[0][0], frames[-1][0]))
            output.write(data)
        tracks.append(entries)
    start = output.size
    output.write(b'D')
    index.update(b'D')
    for count, entries in zip(counts, tracks):
        data = pack('<IH', count, len(entries)) + b''.join(ENTRY.pack(*item) for item in entries)
        output.write(data)
        index.update(data)
    tail = TAIL.pack(b'SKTE', start, output.size - start)
    index.update(tail)
    output.write(tail + index.digest())
    output.write(output.hash.digest())
    return dict(scope='full', joints=len(bones), frames=total, raw_sha256=source.wire.hexdigest())


def decode_stream(source, spool, target, emit):
    bones, dictionary, _ = yield from metadata(source)
    emit('skeleton', bones)
    body_start = source.pos
    positions = {joint: i for i, (joint, _) in enumerate(bones)}
    tracks = [[] for _ in bones]
    used = bytearray(len(dictionary))
    total = blocks = 0
    track = -1
    staged_bytes = 0
    raw_header = b'SKR1' + pack('<H', len(bones)) + bone_bytes(bones)
    raw_base = len(raw_header) + 4*len(bones)
    while True:
        start = source.pos
        tag = yield from source.take(1)
        if tag == b'D':
            source.index.update(tag)
            break
        require(tag == b'B', 'body-tag', start)
        track, entry, frames = yield from read_block(source, start, positions, tracks, dictionary,
                                                     used, total, blocks, track)
        size = sum(9 + 12*(frame[1] & 1) + 8*((frame[1] >> 1) & 1) for frame in frames)
        require(raw_base + staged_bytes + size <= LIMIT, 'output-budget', start)
        write_all(spool, b''.join(map(frame_bytes, frames)))
        staged_bytes += size
        tracks[track].append(entry)
        total += len(frames)
        blocks += 1
        emit('block', (bones[track][0], len(tracks[track])-1, frames))
    source.indexing = True
    _, counts, _ = yield from directory(source, bones, dictionary, start, body_start, tracks)
    tail_at = source.pos
    magic, offset, length = TAIL.unpack((yield from source.take(TAIL.size)))
    require(magic == b'SKTE', 'tail-magic', tail_at)
    require(offset == start, 'tail-offset', tail_at + 4)
    require(length == tail_at - start, 'tail-length', tail_at + 12)
    index_digest = source.index.digest()
    source.indexing = False
    require((yield from source.take(32)) == index_digest, 'index-sha256', tail_at + 16)
    wire_digest = source.wire.digest()
    require((yield from source.take(32)) == wire_digest, 'wire-sha256', tail_at + 48)
    require(all(used), 'unused-dictionary', 6)
    yield from source.eof()
    spool.seek(0)
    raw = Output(target)
    raw.write(raw_header)
    # Stage boundaries follow frame counts, even when empty tracks intervene.
    for count in counts:
        raw.write(pack('<I', count))
        for _ in range(count):
            head = spool.read(9)
            mask = head[8]
            size = 12*(mask & 1) + 8*((mask >> 1) & 1)
            raw.write(head + spool.read(size))
    return report(raw, bones, total)


class Session:
    """Push a stream in arbitrary chunks; finish asserts physical EOF.

    target is a binary writer (or None). receiver(event, payload) runs inline.
    reset discards operation state and binds fresh endpoints.
    """
    def __init__(self, mode, target=None, receiver=None):
        require(mode in ('encode', 'decode'), 'mode')
        self.mode = mode
        self.busy = False
        self.spool = self.parser = None
        self.reset(target, receiver)

    def _dispose(self):
        if self.parser is not None:
            self.parser.close()
            self.parser = None
        if self.spool is not None:
            self.spool.close()
            self.spool = None
        self.partial.clear()

    def _guard(self):
        if self.busy:
            self.failed = True
            raise CodecError('reentry', self.received)

    def _emit(self, event, value):
        if self.receiver is not None:
            try:
                self.receiver(event, value)
            except Exception as error:
                raise CodecError('callback', self.source.pos) from error
            require(not self.failed, 'reentry', self.received)

    def reset(self, target=None, receiver=None):
        self._guard()
        self.close()
        self.target, self.receiver = target, receiver
        self.source = Stream()
        self.received = 0
        self.partial = bytearray()
        self.finished = False
        self.failed = True
        self.spool = TemporaryFile()
        function = encode_stream if self.mode == 'encode' else decode_stream
        self.parser = function(self.source, self.spool, target, self._emit)
        self.wanted = next(self.parser)
        self.failed = False
        return self

    def close(self):
        self._guard()
        if self.parser is not None or self.spool is not None:
            self.failed = True
            self._dispose()

    def _enter(self):
        self._guard()
        require(not self.failed and not self.finished, 'session-terminal', self.received)
        self.busy = True

    def feed(self, data):
        self._enter()
        try:
            view = memoryview(data).cast('B')
            while view:
                require(self.wanted is not None, 'trailing-data', self.received)
                take = min(self.wanted - len(self.partial), len(view))
                self.partial.extend(view[:take])
                self.received += take
                view = view[take:]
                if len(self.partial) == self.wanted:
                    field = bytes(self.partial)
                    self.partial.clear()
                    self.wanted = self.parser.send(field)
            require(not self.failed, 'reentry', self.received)
        except BaseException:
            self.failed = True
            self._dispose()
            raise
        finally:
            self.busy = False

    def finish(self):
        self._enter()
        try:
            require(self.wanted is None, 'truncated', self.received)
            try:
                self.parser.send(None)
            except StopIteration as done:
                require(not self.failed, 'reentry', self.received)
                self.finished = True
                return done.value
            raise RuntimeError('parser failed to finish')
        except BaseException:
            self.failed = True
            raise
        finally:
            self.busy = False
            self._dispose()


def transfer(mode, source, target=None, receiver=None):
    session = Session(mode, target, receiver)
    try:
        while True:
            data = source.read(CHUNK)
            require(data is not None, 'read-progress', session.received)
            if not data:
                return session.finish()
            session.feed(data)
    finally:
        session.close()


def extract(source, joint, start, end, target=None):
    require(MIN_TICK <= start <= end <= MAX_GAP + 1, 'query-range')
    size = source.seek(0, 2)
    require(size <= LIMIT, 'input-budget', LIMIT)
    require(size >= TAIL_SIZE, 'truncated', size)
    tail_at = size - TAIL_SIZE

    def exact(n):
        output = bytearray()
        while len(output) < n:
            part = source.read(n - len(output))
            require(part, 'truncated', source.tell())
            output.extend(part)
        return bytes(output)

    source.seek(tail_at)
    tail = exact(TAIL_SIZE)
    magic, offset, length = TAIL.unpack(tail[:16])
    require(magic == b'SKTE', 'tail-magic', tail_at)
    require(12 <= offset < tail_at, 'tail-offset', tail_at + 4)
    require(length == tail_at - offset, 'tail-length', tail_at + 12)
    source.seek(0)
    stream = Stream()
    stream.bound = offset
    bones, dictionary, _ = drive(metadata(stream), exact)
    body_start = stream.pos
    source.seek(offset)
    stream.pos, stream.bound, stream.indexing = offset, tail_at, True
    require(drive(stream.take(1), exact) == b'D', 'directory-tag', offset)
    tracks, _, _ = drive(directory(stream, bones, dictionary, offset, body_start), exact)
    require(stream.pos == tail_at, 'directory-length', stream.pos)
    stream.index.update(tail[:16])
    require(stream.index.digest() == tail[16:48], 'index-sha256', tail_at + 16)
    positions = {joint_id: i for i, (joint_id, _) in enumerate(bones)}
    require(joint in positions, 'unknown-joint')
    selected = positions[joint]
    entries = tracks[selected]
    low = bisect_left(entries, start, key=lambda entry: entry[-1])
    high = bisect_left(entries, end, key=lambda entry: entry[-2]) if start < end else low
    raw = Output(target)
    count = 0
    with TemporaryFile() as spool:
        staged_bytes = 0
        for number in range(low, high):
            entry = entries[number]
            source.seek(entry[0])
            stream.pos = entry[0]
            stream.bound = entry[0] + entry[1]
            stream.indexing = False
            require(drive(stream.take(1), exact) == b'B', 'body-tag', entry[0])
            _, _, frames = drive(read_block(stream, entry[0], {joint: selected},
                                           None, dictionary, None, 0, 0, selected,
                                           (number, entry), entries[number-1][-1] if number else None), exact)
            for frame in frames:
                if start <= frame[0] < end:
                    data = frame_bytes(frame)
                    require(staged_bytes + len(data) + 6 + 12*len(bones) <= LIMIT,
                            'output-budget', entry[0])
                    write_all(spool, data)
                    staged_bytes += len(data)
                    count += 1
        raw.write(b'SKR1' + pack('<H', len(bones)) + bone_bytes(bones))
        for i in range(len(bones)):
            raw.write(pack('<I', count if i == selected else 0))
            if i == selected:
                spool.seek(0)
                while data := spool.read(CHUNK):
                    raw.write(data)
    return report(raw, bones, count, 'local', joint=joint, blocks=high-low)


def write_sample_pack(bones, dictionary, extra, tracks, target):
    """Emit a fresh SKT1 for sampled tracks; every other track stays empty."""
    output = Output(target)
    index = sha256()
    total = sum(map(len, tracks))
    require(len(dictionary) <= MAX_TICKS and total <= MAX_FRAMES, 'output-budget')
    header = b'SKT1' + pack('<HIH', len(bones), len(dictionary), len(extra)) + bone_bytes(bones)
    output.write(header)
    index.update(header)
    if dictionary:
        data = pack('<q', dictionary[0])
        output.write(data)
        index.update(data)
        for a, b in zip(dictionary, dictionary[1:]):
            require(0 < b - a <= MAX_GAP, 'tick-gap')
            data = uleb(b - a)
            output.write(data)
            index.update(data)
    output.write(extra)
    index.update(extra)
    positions = {tick: i for i, tick in enumerate(dictionary)}
    entries_per_track = []
    blocks = 0
    for joint, frames in ((bone[0], track) for bone, track in zip(bones, tracks)):
        entries = []
        for number, first in enumerate(range(0, len(frames), 64)):
            chunk = frames[first:first+64]
            data = make_block(joint, number, chunk, positions)
            entries.append((output.size, len(data), len(chunk), chunk[0][0], chunk[-1][0]))
            output.write(data)
            blocks += 1
        entries_per_track.append(entries)
    require(blocks <= MAX_BLOCKS, 'block-budget')
    start = output.size
    output.write(b'D')
    index.update(b'D')
    for count, entries in zip(map(len, tracks), entries_per_track):
        data = pack('<IH', count, len(entries)) + b''.join(ENTRY.pack(*item) for item in entries)
        output.write(data)
        index.update(data)
    tail = TAIL.pack(b'SKTE', start, output.size - start)
    index.update(tail)
    output.write(tail + index.digest())
    output.write(output.hash.digest())
    return total


def sample(source, joints, ticks, target=None):
    """Resample selected joints at arbitrary ticks into a standalone SKT1.

    Only metadata, the directory and the blocks needed to source each pose
    are read and validated; corrupt blocks outside that local set do not
    affect the result.
    """
    ticks = list(ticks)
    joints = list(joints)
    require(ticks and len(ticks) <= 256, 'query-size')
    require(all(type(tick) is int and MIN_TICK <= tick <= MAX_GAP for tick in ticks), 'tick-range')
    require(len(set(ticks)) == len(ticks), 'query-duplicate')
    require(joints and all(type(joint) is int for joint in joints)
            and len(set(joints)) == len(joints), 'query-joints')
    size = source.seek(0, 2)
    require(size <= LIMIT, 'input-budget', LIMIT)
    require(size >= TAIL_SIZE, 'truncated', size)
    tail_at = size - TAIL_SIZE

    def exact(n):
        output = bytearray()
        while len(output) < n:
            part = source.read(n - len(output))
            require(part, 'truncated', source.tell())
            output.extend(part)
        return bytes(output)

    source.seek(tail_at)
    tail = exact(TAIL_SIZE)
    magic, offset, length = TAIL.unpack(tail[:16])
    require(magic == b'SKTE', 'tail-magic', tail_at)
    require(12 <= offset < tail_at, 'tail-offset', tail_at + 4)
    require(length == tail_at - offset, 'tail-length', tail_at + 12)
    source.seek(0)
    stream = Stream()
    stream.bound = offset
    bones, dictionary, extra = drive(metadata(stream), exact)
    body_start = stream.pos
    source.seek(offset)
    stream.pos, stream.bound, stream.indexing = offset, tail_at, True
    require(drive(stream.take(1), exact) == b'D', 'directory-tag', offset)
    directory_tracks, _, _ = drive(directory(stream, bones, dictionary, offset, body_start), exact)
    require(stream.pos == tail_at, 'directory-length', stream.pos)
    stream.index.update(tail[:16])
    require(stream.index.digest() == tail[16:48], 'index-sha256', tail_at + 16)
    positions = {joint_id: i for i, (joint_id, _) in enumerate(bones)}
    for joint in joints:
        require(joint in positions, 'unknown-joint')
    ordered_ticks = sorted(set(ticks))
    result_tracks = [[] for _ in bones]
    accessed = 0

    def load_block(track_index, number, entry):
        source.seek(entry[0])
        stream.pos = entry[0]
        stream.bound = entry[0] + entry[1]
        stream.indexing = False
        require(drive(stream.take(1), exact) == b'B', 'body-tag', entry[0])
        _, _, frames = drive(
            read_block(stream, entry[0], {bones[track_index][0]: track_index}, None, dictionary,
                       None, 0, 0, track_index, (number, entry),
                       directory_tracks[track_index][number-1][-1] if number else None), exact)
        return frames

    for joint in joints:
        track_index = positions[joint]
        entries = directory_tracks[track_index]
        decoded = {}

        def frames_of(number):
            if number not in decoded:
                decoded[number] = load_block(track_index, number, entries[number])
            return decoded[number]

        for tick in ordered_ticks:
            anchor = bisect_right(entries, tick, key=lambda entry: entry[4])
            latest = {}
            if anchor < len(entries):
                block_frames = frames_of(anchor)
                for frame in block_frames:
                    if frame[0] > tick:
                        break
                    for channel in range(2):
                        if frame[1] & (1 << channel):
                            latest[channel] = frame[2][channel]
            if anchor:
                block_number = anchor - 1
                while block_number >= 0 and len(latest) < 2:
                    block_frames = frames_of(block_number)
                    for frame in reversed(block_frames):
                        for channel in range(2):
                            if channel not in latest and frame[1] & (1 << channel):
                                latest[channel] = frame[2][channel]
                    block_number -= 1
            mask = sum(1 << channel for channel in latest)
            pose = [list(DEFAULT[channel]) for channel in range(2)]
            for channel, value in latest.items():
                pose[channel] = list(value)
            result_tracks[track_index].append(
                (tick, mask, (tuple(pose[0]), tuple(pose[1]))))
        accessed += len(decoded)
    total = write_sample_pack(bones, ordered_ticks, extra, result_tracks, target)
    raw = Output(None)
    raw_header = b'SKR1' + pack('<H', len(bones)) + bone_bytes(bones)
    with TemporaryFile() as spool:
        staged_bytes = 0
        for track in result_tracks:
            for frame in track:
                data = frame_bytes(frame)
                require(staged_bytes + len(data) + len(raw_header) + 4*len(bones) <= LIMIT,
                        'output-budget')
                write_all(spool, data)
                staged_bytes += len(data)
        raw.write(raw_header)
        spool.seek(0)
        for track in result_tracks:
            raw.write(pack('<I', len(track)))
            for _ in track:
                head = spool.read(9)
                mask = head[8]
                raw.write(head + spool.read(12*(mask & 1) + 8*((mask >> 1) & 1)))
    return report(raw, bones, total, 'local', selected=joints, blocks=accessed)
