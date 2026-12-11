"""SKD1 reversible differential artifacts for SKT1 archives.

A SKD1 artifact binds the two canonical SKR1 endpoint contents by their
SHA-256 digests and carries an ordered, self-validating alignment script
per skeleton track.  The same artifact applies in either direction:

* ``update`` consumes the old SKT1 and produces the new one;
* ``undo`` consumes the new SKT1 and restores the old one.

Wire format (all fixed integers little-endian; ULEB128 is the canonical
shortest form used by the SKR1/SKT1 codec)::

    SKD1 header
      4s   magic b'SKD1'
      u8   format version (1)
      u8   flags (0)
      u16  skeleton joint count (<= 256)
      ..   skeleton table: count * (u32 joint id, u32 parent id)
      32B  SHA-256 of the canonical SKR1 of the old version
      32B  SHA-256 of the canonical SKR1 of the new version
      u32  body length L
    body (L bytes), one section per skeleton entry, in skeleton order:
      u32  old track frame count
      u32  new track frame count
      u16  script step count
      steps, each starting with a tag:
        1 KEEP  : uleb run length k (copies k unchanged base frames)
        2 EDIT  : FrameEdit (one aligned old<->new frame pair)
        3 DROP  : FullFrame (old-only frame; deleted forward / inserted back)
        4 ADD   : FullFrame (new-only frame; inserted forward / deleted back)
    tail
      u32  CRC32 of the body
      32B  SHA-256 of header+body+CRC (everything before this digest)

    FrameEdit:
      zigzag-uleb old tick (i64 domain), zigzag-uleb new tick
      u8 old mask, u8 new mask (bits 0 translation i32x3, 1 rotation i16x4)
      u8 changed-channel bitmap (bits 0/1; set only when the endpoint
         channel states or component tuples differ)
      per set bit, in ascending channel order: the old endpoint components
         (fixed width, only if the old mask has the channel) followed by the
         new endpoint components (only if the new mask has it).

    FullFrame is exactly a canonical SKR1 frame: i64 tick, u8 mask, then the
    present channels in mask order (three i32 / four i16).

The format is deterministic: generation is a pure function of the two
decoded canonical tracks plus the shared skeleton, and independent processes
produce byte-identical artifacts.
"""
from contextlib import contextmanager, nullcontext
from hashlib import sha256
from io import BytesIO
import os
from struct import Struct, pack, unpack
from tempfile import TemporaryFile
from zlib import crc32

from .codec import (CHUNK, LIMIT, MAX_FRAMES, MAX_TRACK, MIN_TICK, ROOT,
                    CodecError, Output, Slice, Stream, bone_bytes, drive,
                    frame_bytes, read_frame, require, skeleton, transfer, uleb)

DIFF_MAGIC = b'SKD1'
DIFF_VERSION = 1
DIFF_FLAGS = 0
DIFF_LIMIT = LIMIT
DIFF_TAIL = 36  # u32 CRC + 32B digest
DIFF_HEADER_FIXED = 4 + 1 + 1 + 2 + 32 + 32 + 4  # 76 without skeleton

TAG_KEEP = 1
TAG_EDIT = 2
TAG_DROP = 3
TAG_ADD = 4

UPDATE = 'update'
UNDO = 'undo'
DIRECTIONS = (UPDATE, UNDO)

DIRECTION_ALIASES = {
    'update': UPDATE, 'up': UPDATE, 'forward': UPDATE, 'fwd': UPDATE,
    'apply': UPDATE, 'patch': UPDATE, 'old-to-new': UPDATE, 'old2new': UPDATE,
    'undo': UNDO, 'down': UNDO, 'backward': UNDO, 'back': UNDO,
    'reverse': UNDO, 'revert': UNDO, 'restore': UNDO, 'rollback': UNDO,
    'new-to-old': UNDO, 'new2old': UNDO,
}


def normalize_direction(value):
    """Map user-facing direction spellings to the canonical ``update``/``undo``."""
    if value is None:
        return None
    key = str(value).strip().lower().replace('_', '-')
    try:
        return DIRECTION_ALIASES[key]
    except KeyError:
        raise CodecError('direction') from None

_CHANNEL_WIDTH = (3, 4)          # component counts for mask bits 0, 1
_CHANNEL_FMT = ('<iii', '<hhhh')  # fixed component layouts
_I32_BOUND = 1 << 31
_I16_BOUND = 1 << 15


class DiffArtifact:
    """Parsed and integrity-checked SKD1 artifact."""

    def __init__(self, bones, old_sha, new_sha, sections, data):
        self.bones = bones
        self.old_sha = old_sha
        self.new_sha = new_sha
        self.sections = sections
        self.data = data
        self.artifact_sha256 = sha256(data).hexdigest()

    @property
    def bytes(self):
        return len(self.data)


def zigzag_encode(value):
    require(MIN_TICK <= value <= (1 << 63) - 1, 'diff-tick-range')
    return uleb((value << 1) ^ (value >> 63))


def zigzag_decode(reader):
    raw = reader.number((1 << 64) - 1)
    value = (raw >> 1) ^ -(raw & 1)
    require(MIN_TICK <= value <= (1 << 63) - 1, 'diff-tick-range', reader.pos)
    return value


def read_components(reader, channel):
    count = _CHANNEL_WIDTH[channel]
    fmt = _CHANNEL_FMT[channel]
    values = unpack(fmt, reader.take(Struct(fmt).size))
    bound = _I32_BOUND if channel == 0 else _I16_BOUND
    for component in values:
        require(-bound <= component < bound, 'diff-coordinate-range', reader.pos)
    return values


def write_components(channel, values):
    return pack(_CHANNEL_FMT[channel], *values)


def read_full_frame(reader):
    """Parse one canonical SKR1 frame from a bounded reader."""
    tick = unpack('<q', reader.take(8))[0]
    mask = reader.take(1)[0]
    require(mask < 4, 'diff-mask', reader.pos - 1)
    values = [None, None]
    for channel in range(2):
        if mask & (1 << channel):
            values[channel] = read_components(reader, channel)
    pose = [((0, 0, 0)), ((0, 0, 0, 32767))]
    for channel in range(2):
        if values[channel] is not None:
            pose[channel] = values[channel]
    return tick, mask, (tuple(pose[0]), tuple(pose[1]))


def write_full_frame(frame):
    return frame_bytes(frame)


def parse_bones(reader, count):
    require(count <= 256, 'joint-count', reader.pos)
    bones = []
    parents = {}
    for _ in range(count):
        offset = reader.pos
        joint, parent = unpack('<II', reader.take(8))
        require(joint < ROOT and (not bones or joint > bones[-1][0]),
                'joint-id', offset)
        bones.append((joint, parent))
        parents[joint] = parent
    for joint, parent in bones:
        require(parent == ROOT or parent in parents, 'parent-id')
        seen = {joint}
        while parent != ROOT:
            require(parent not in seen, 'parent-cycle')
            require(len(seen) <= 32, 'parent-depth')
            seen.add(parent)
            parent = parents.get(parent, ROOT)
    return tuple(bones)


def parse_edit(reader):
    tick_old = zigzag_decode(reader)
    tick_new = zigzag_decode(reader)
    mask_old = reader.take(1)[0]
    mask_new = reader.take(1)[0]
    require(mask_old < 4 and mask_new < 4, 'diff-mask', reader.pos - 1)
    bitmap = reader.take(1)[0]
    require(bitmap & ~3 == 0, 'diff-channel', reader.pos - 1)
    channels = {}
    for channel in range(2):
        if not (bitmap & (1 << channel)):
            # A presence transition must always be recorded in the bitmap.
            require(((mask_old >> channel) & 1) == ((mask_new >> channel) & 1),
                    'diff-change', reader.pos)
            continue
        old_present = bool(mask_old & (1 << channel))
        new_present = bool(mask_new & (1 << channel))
        require(old_present or new_present, 'diff-channel', reader.pos)
        old_components = read_components(reader, channel) if old_present else None
        new_components = read_components(reader, channel) if new_present else None
        if old_present and new_present:
            require(old_components != new_components, 'diff-canonical', reader.pos)
        channels[channel] = (old_components, new_components)
    return ('edit', tick_old, tick_new, mask_old, mask_new, channels)


def parse_section(reader):
    old_count = unpack('<I', reader.take(4))[0]
    new_count = unpack('<I', reader.take(4))[0]
    require(old_count <= MAX_TRACK and new_count <= MAX_TRACK, 'diff-count', reader.pos - 8)
    step_count = unpack('<H', reader.take(2))[0]
    steps = []
    for _ in range(step_count):
        tag = reader.take(1)[0]
        if tag == TAG_KEEP:
            count = reader.number(MAX_TRACK)
            require(count > 0, 'diff-count', reader.pos)
            steps.append(('keep', count))
        elif tag == TAG_EDIT:
            steps.append(parse_edit(reader))
        elif tag == TAG_DROP:
            steps.append(('drop', read_full_frame(reader)))
        elif tag == TAG_ADD:
            steps.append(('add', read_full_frame(reader)))
        else:
            raise CodecError('diff-tag', reader.pos - 1)
    return old_count, new_count, steps


def validate_script(section):
    """Static cursor walk: the script must account for every endpoint frame."""
    old_count, new_count, steps = section
    old_cursor = new_cursor = 0
    for step in steps:
        kind = step[0]
        if kind == 'keep':
            old_cursor += step[1]
            new_cursor += step[1]
        elif kind == 'edit':
            old_cursor += 1
            new_cursor += 1
        elif kind == 'drop':
            old_cursor += 1
        elif kind == 'add':
            new_cursor += 1
        else:  # pragma: no cover - parser guarantees tags
            raise CodecError('diff-tag')
        require(old_cursor <= old_count and new_cursor <= new_count,
                'diff-script')
    require(old_cursor == old_count and new_cursor == new_count, 'diff-script')


def parse_diff(data):
    """Parse, integrity-check and semantically validate a SKD1 byte string."""
    require(isinstance(data, (bytes, bytearray, memoryview)), 'diff-type')
    data = bytes(data)
    require(len(data) <= DIFF_LIMIT, 'diff-budget', 0)
    require(len(data) >= DIFF_HEADER_FIXED + DIFF_TAIL, 'diff-truncated', len(data))
    reader = Slice(data, 0)
    magic = reader.take(4)
    require(magic == DIFF_MAGIC, 'diff-magic', 0)
    version = reader.take(1)[0]
    require(version == DIFF_VERSION, 'diff-version', 4)
    flags = reader.take(1)[0]
    require(flags == DIFF_FLAGS, 'diff-flags', 5)
    joint_count = unpack('<H', reader.take(2))[0]
    bones = parse_bones(reader, joint_count)
    old_sha = reader.take(32)
    new_sha = reader.take(32)
    body_length = unpack('<I', reader.take(4))[0]
    header_end = reader.pos
    require(body_length <= DIFF_LIMIT - header_end - DIFF_TAIL, 'diff-count', header_end + 12)
    expected_end = header_end + body_length + DIFF_TAIL
    require(len(data) == expected_end,
            'diff-truncated' if len(data) < expected_end else 'diff-tail',
            min(len(data), expected_end))
    body = data[header_end:header_end + body_length]
    crc_offset = header_end + body_length
    stored_crc = unpack('<I', data[crc_offset:crc_offset + 4])[0]
    require(stored_crc == (crc32(body) & 0xffffffff), 'diff-crc', crc_offset)
    digest_offset = crc_offset + 4
    stored_digest = data[digest_offset:digest_offset + 32]
    require(stored_digest == sha256(data[:digest_offset]).digest(),
            'diff-sha256', digest_offset)
    body_reader = Slice(body, 0)
    sections = []
    total_old = total_new = 0
    for _ in range(len(bones)):
        section = parse_section(body_reader)
        validate_script(section)
        total_old += section[0]
        total_new += section[1]
        require(total_old <= MAX_FRAMES and total_new <= MAX_FRAMES, 'diff-count')
        sections.append(section)
    require(body_reader.pos == len(body), 'diff-body-tail', body_reader.pos)
    return DiffArtifact(bones, old_sha, new_sha, sections, data)


# ---------------------------------------------------------------------------
# Generation: deterministic alignment of two canonical track frame lists.
# ---------------------------------------------------------------------------

def make_edit_step(old_frame, new_frame):
    """Field-level symmetric edit tuple between two aligned frames."""
    ot, om, ov = old_frame
    nt, nm, nv = new_frame
    channels = {}
    for channel in range(2):
        old_present = bool(om & (1 << channel))
        new_present = bool(nm & (1 << channel))
        old_components = ov[channel] if old_present else None
        new_components = nv[channel] if new_present else None
        differs = (old_present != new_present or
                   (old_present and new_present and old_components != new_components))
        if differs:
            channels[channel] = (old_components, new_components)
    return ('edit', ot, nt, om, nm, channels)


def align_track(old_frames, new_frames):
    """Return a validated script section for one track.

    Frames are strictly tick-ordered and ticks are unique inside a valid
    track.  Shared ticks are anchor pairs (a tick rename therefore falls
    into the adjacent positional gap and becomes an EDIT).  Gaps between
    anchors are paired positionally; surplus frames become DROP/ADD.
    """
    old_by_tick = {frame[0]: i for i, frame in enumerate(old_frames)}
    new_by_tick = {frame[0]: i for i, frame in enumerate(new_frames)}
    common = sorted(set(old_by_tick) & set(new_by_tick))
    actions = []  # ('k',) unchanged aligned frame / ('e', o, n) / ('d', f) / ('a', f)
    oi = ni = 0

    def gap(go, gn):
        paired = min(go, gn)
        for k in range(paired):
            actions.append(('e', old_frames[oi + k], new_frames[ni + k]))
        for k in range(paired, go):
            actions.append(('d', old_frames[oi + k]))
        for k in range(paired, gn):
            actions.append(('a', new_frames[ni + k]))

    for tick in common:
        ai, bi = old_by_tick[tick], new_by_tick[tick]
        gap(ai - oi, bi - ni)
        old_frame, new_frame = old_frames[ai], new_frames[bi]
        if old_frame == new_frame:
            actions.append(('k',))
        else:
            actions.append(('e', old_frame, new_frame))
        oi, ni = ai + 1, bi + 1
    gap(len(old_frames) - oi, len(new_frames) - ni)

    steps = []
    keep_run = 0

    def flush_keep():
        nonlocal keep_run
        if keep_run:
            steps.append(('keep', keep_run))
            keep_run = 0

    for action in actions:
        if action[0] == 'k':
            keep_run += 1
        else:
            flush_keep()
            if action[0] == 'e':
                steps.append(make_edit_step(action[1], action[2]))
            elif action[0] == 'd':
                steps.append(('drop', action[1]))
            else:
                steps.append(('add', action[1]))
    flush_keep()
    section = (len(old_frames), len(new_frames), steps)
    validate_script(section)
    return section


def align_scripts(bones, old_tracks, new_tracks):
    require(len(old_tracks) == len(bones) == len(new_tracks), 'skeleton-mismatch')
    return [align_track(old, new) for old, new in zip(old_tracks, new_tracks)]


def serialize_step(step):
    kind = step[0]
    if kind == 'keep':
        return TAG_KEEP.to_bytes(1, 'little') + uleb(step[1])
    if kind == 'edit':
        return _encode_edit_tuple(step)
    if kind == 'drop':
        return TAG_DROP.to_bytes(1, 'little') + write_full_frame(step[1])
    if kind == 'add':
        return TAG_ADD.to_bytes(1, 'little') + write_full_frame(step[1])
    raise CodecError('diff-tag')


def _encode_edit_tuple(step):
    _, tick_old, tick_new, mask_old, mask_new, channels = step
    out = bytearray((TAG_EDIT,))
    out += zigzag_encode(tick_old)
    out += zigzag_encode(tick_new)
    out += bytes((mask_old, mask_new))
    bitmap = 0
    blocks = bytearray()
    for channel in range(2):
        block = channels.get(channel)
        if block is None:
            continue
        old_components, new_components = block
        bitmap |= 1 << channel
        if old_components is not None:
            blocks += write_components(channel, old_components)
        if new_components is not None:
            blocks += write_components(channel, new_components)
    out.append(bitmap)
    out += blocks
    return bytes(out)


def serialize_artifact(bones, sections, old_sha, new_sha):
    body = bytearray()
    for old_count, new_count, steps in sections:
        body += pack('<IIH', old_count, new_count, len(steps))
        for step in steps:
            body += serialize_step(step)
    header = bytearray(DIFF_MAGIC + bytes((DIFF_VERSION, DIFF_FLAGS)))
    header += pack('<H', len(bones))
    header += bone_bytes(bones)
    header += old_sha + new_sha
    header += pack('<I', len(body))
    prefix = bytes(header) + bytes(body) + pack('<I', crc32(bytes(body)) & 0xffffffff)
    return prefix + sha256(prefix).digest()


def serialize_skr(bones, tracks):
    out = bytearray(b'SKR1' + pack('<H', len(bones)) + bone_bytes(bones))
    for frames in tracks:
        out += pack('<I', len(frames))
        for frame in frames:
            out += frame_bytes(frame)
    return bytes(out)


# ---------------------------------------------------------------------------
# Applying a validated artifact to a base track set.
# ---------------------------------------------------------------------------

def _edit_target_frame(step, side, base_frame):
    """Construct the endpoint frame for ``side`` ('old'/'new')."""
    _kind, tick_old, tick_new, mask_old, mask_new, channels = step
    if side == 'old':
        tick, mask, anchor_mask = tick_old, mask_old, mask_old
    else:
        tick, mask, anchor_mask = tick_new, mask_new, mask_new
    values = [((0, 0, 0)), ((0, 0, 0, 32767))]
    for channel in range(2):
        if not (mask & (1 << channel)):
            continue
        block = channels.get(channel)
        if block is not None:
            components = block[0] if side == 'old' else block[1]
            require(components is not None, 'diff-change')
            values[channel] = components
        else:
            # Unchanged channel: inherited from the base frame (which is the
            # anchor side for this direction).
            require(base_frame[1] & (1 << channel), 'diff-change')
            values[channel] = base_frame[2][channel]
    return tick, mask, (tuple(values[0]), tuple(values[1]))


def apply_artifact(art, base_tracks, direction):
    require(direction in DIRECTIONS, 'direction')
    update = direction == UPDATE
    require(len(base_tracks) == len(art.bones), 'skeleton-mismatch')
    out_tracks = []
    for track_index, section in enumerate(art.sections):
        old_count, new_count, steps = section
        expected_base = old_count if update else new_count
        base = base_tracks[track_index]
        require(len(base) == expected_base, 'version-mismatch', track_index)
        cursor = 0
        produced = []
        for step in steps:
            kind = step[0]
            if kind == 'keep':
                count = step[1]
                require(cursor + count <= len(base), 'diff-script')
                produced.extend(base[cursor:cursor + count])
                cursor += count
            elif kind == 'edit':
                require(cursor < len(base), 'diff-script')
                base_frame = base[cursor]
                if update:
                    require(base_frame[0] == step[1] and base_frame[1] == step[3],
                            'diff-conflict')
                    for channel, (old_components, _new) in step[5].items():
                        if step[3] & (1 << channel):
                            require(base_frame[2][channel] == old_components,
                                    'diff-conflict')
                    produced.append(_edit_target_frame(step, 'new', base_frame))
                else:
                    require(base_frame[0] == step[2] and base_frame[1] == step[4],
                            'diff-conflict')
                    for channel, (_old, new_components) in step[5].items():
                        if step[4] & (1 << channel):
                            require(base_frame[2][channel] == new_components,
                                    'diff-conflict')
                    produced.append(_edit_target_frame(step, 'old', base_frame))
                cursor += 1
            elif kind == 'drop':
                stored = step[1]
                if update:
                    require(cursor < len(base) and base[cursor] == stored,
                            'diff-conflict')
                    cursor += 1
                else:
                    produced.append(stored)
            elif kind == 'add':
                stored = step[1]
                if update:
                    produced.append(stored)
                else:
                    require(cursor < len(base) and base[cursor] == stored,
                            'diff-conflict')
                    cursor += 1
            else:  # pragma: no cover
                raise CodecError('diff-tag')
        require(cursor == len(base), 'diff-script')
        out_tracks.append(produced)
    return art.bones, out_tracks


def diff_stats(art):
    changed_tracks = 0
    changes = 0
    by_tag = {TAG_KEEP: 0, TAG_EDIT: 0, TAG_DROP: 0, TAG_ADD: 0}
    for _old, _new, steps in art.sections:
        track_changes = 0
        for step in steps:
            if step[0] != 'keep':
                track_changes += 1
                changes += 1
            by_tag[{ 'keep': TAG_KEEP, 'edit': TAG_EDIT, 'drop': TAG_DROP,
                     'add': TAG_ADD }[step[0]]] += 1
        if track_changes:
            changed_tracks += 1
    return dict(changed_tracks=changed_tracks, changes=changes,
                edits=by_tag[TAG_EDIT], drops=by_tag[TAG_DROP], adds=by_tag[TAG_ADD])


# ---------------------------------------------------------------------------
# SKR1 reading of library-produced canonical spools.
# ---------------------------------------------------------------------------

def read_skr(source):
    """Read a canonical SKR1 binary stream into ``(bones, tracks)``.

    The source is a buffered binary file positioned at zero; every read is
    driven through the same bounded parser used by the SKR1 encoder.
    """
    stream = Stream()
    require(drive(stream.take(4), source.read) == b'SKR1', 'magic', 0)
    count, = drive(stream.fields('<H'), source.read)
    bones = drive(skeleton(stream, count), source.read)
    tracks = []
    for _ in range(count):
        frame_count, = drive(stream.fields('<I'), source.read)
        require(frame_count <= MAX_TRACK, 'frame-count', stream.pos)
        frames = []
        previous = None
        for _ in range(frame_count):
            frame = drive(read_frame(stream, previous), source.read)
            previous = frame[0]
            frames.append(frame)
        tracks.append(frames)
    return bones, tracks


def read_all_chunked(source, limit=DIFF_LIMIT):
    """Read a binary stream in <=64 KiB requests, enforcing the artifact cap."""
    parts = []
    total = 0
    while True:
        chunk = source.read(CHUNK)
        require(chunk is not None, 'read-progress')
        if not chunk:
            break
        total += len(chunk)
        require(total <= limit, 'diff-budget', total)
        parts.append(bytes(chunk))
    return b''.join(parts)


def coerce_diff_bytes(diff):
    if isinstance(diff, DiffArtifact):
        return diff.data
    if isinstance(diff, (bytes, bytearray, memoryview)):
        return bytes(diff)
    if hasattr(diff, 'read'):
        return read_all_chunked(diff)
    if isinstance(diff, (str, os.PathLike)):
        with open(os.fspath(diff), 'rb') as handle:
            return read_all_chunked(handle)
    raise CodecError('diff-type')


def decode_skt_stream(source):
    """Full-verify a SKT1 stream and decode it to canonical SKR tracks.

    Returns ``(bones, tracks, raw_sha256_hex)``; all archive acceptance
    checks (blocks, CRCs, directory, index and wire digests, coverage) run
    inside :func:`transfer`.
    """
    spool = TemporaryFile()
    try:
        info = transfer('decode', source, Output(spool))
        spool.seek(0)
        bones, tracks = read_skr(spool)
        return bones, tracks, info['raw_sha256']
    finally:
        spool.close()


def build_diff(old_source, new_source):
    """Verify both SKT1 streams and build the deterministic SKD1 bytes.

    Returns ``(artifact_bytes, report)``.  The artifact is parsed back and
    both directions are exercised against the decoded endpoint tracks as a
    generation-time self-check.
    """
    old_bones, old_tracks, old_sha_hex = decode_skt_stream(old_source)
    new_bones, new_tracks, new_sha_hex = decode_skt_stream(new_source)
    require(old_bones == new_bones, 'skeleton-mismatch')
    old_sha = bytes.fromhex(old_sha_hex)
    new_sha = bytes.fromhex(new_sha_hex)
    sections = align_scripts(old_bones, old_tracks, new_tracks)
    data = serialize_artifact(old_bones, sections, old_sha, new_sha)
    art = parse_diff(data)
    # Generation self-check: the published candidate must restore both
    # canonical endpoint SKR1 byte streams exactly.
    _bones, forward = apply_artifact(art, old_tracks, UPDATE)
    require(sha256(serialize_skr(old_bones, forward)).digest() == new_sha,
            'diff-selfcheck')
    _bones, backward = apply_artifact(art, new_tracks, UNDO)
    require(sha256(serialize_skr(old_bones, backward)).digest() == old_sha,
            'diff-selfcheck')
    stats = diff_stats(art)
    report = dict(
        scope='diff', kind='skd1', bytes=len(data),
        artifact_sha256=art.artifact_sha256,
        old_raw_sha256=old_sha_hex, new_raw_sha256=new_sha_hex,
        joints=len(old_bones), tracks=len(sections),
        old_frames=sum(section[0] for section in sections),
        new_frames=sum(section[1] for section in sections), **stats)
    return data, report


def apply_diff_to_skr(art, base_source, direction):
    """Apply a parsed artifact to a matching SKT1 base stream.

    Runs the full SKT1 acceptance contract on the base, binds it to the
    artifact endpoint hash and skeleton, applies the script, and verifies
    the reconstructed canonical SKR1 hash.  Returns ``(skr_bytes, report)``.
    """
    require(isinstance(art, DiffArtifact), 'diff-type')
    require(direction in DIRECTIONS, 'direction')
    bones, base_tracks, base_sha_hex = decode_skt_stream(base_source)
    base_sha = bytes.fromhex(base_sha_hex)
    expected_base = art.old_sha if direction == UPDATE else art.new_sha
    require(base_sha == expected_base, 'version-mismatch')
    require(bones == art.bones, 'skeleton-mismatch')
    _bones, out_tracks = apply_artifact(art, base_tracks, direction)
    skr = serialize_skr(art.bones, out_tracks)
    wanted = art.new_sha if direction == UPDATE else art.old_sha
    require(sha256(skr).digest() == wanted, 'diff-conflict')
    report = dict(scope='full', joints=len(art.bones),
                  frames=sum(len(track) for track in out_tracks),
                  raw_sha256=sha256(skr).hexdigest(),
                  direction=direction, diff_sha256=art.artifact_sha256)
    return skr, report


def encode_skr_to_skt(skr, target):
    """Encode canonical SKR1 bytes into a binary target via the codec."""
    return transfer('encode', BytesIO(skr), target)


def inspect_report(diff):
    """Parse an artifact (bytes/path/stream) and return public metadata."""
    data = coerce_diff_bytes(diff)
    art = parse_diff(data)
    stats = diff_stats(art)
    return dict(scope='diff-info', kind='skd1', version=DIFF_VERSION,
                bytes=len(data), artifact_sha256=art.artifact_sha256,
                old_raw_sha256=art.old_sha.hex(),
                new_raw_sha256=art.new_sha.hex(),
                joints=len(art.bones),
                skeleton=[[joint, parent] for joint, parent in art.bones],
                old_frames=sum(section[0] for section in art.sections),
                new_frames=sum(section[1] for section in art.sections),
                **stats)


@contextmanager
def _input_stream(value):
    if isinstance(value, (str, os.PathLike)):
        from .publish import open_input
        handle = open_input(os.fspath(value))
        try:
            yield handle
        finally:
            handle.close()
    elif isinstance(value, (bytes, bytearray, memoryview)):
        yield BytesIO(bytes(value))
    else:
        yield value


def make_diff(old, new, dest=None):
    """Python entry point: build a SKD1 artifact from two SKT1 versions.

    ``old``/``new`` are paths or binary readable SKT1 streams.  ``dest`` may
    be ``None`` (return the artifact bytes), a path-like (publish through the
    cooperative atomic publication contract) or a binary writer (receive the
    artifact bytes).  With a writer or path the operation report is returned;
    with ``dest=None`` the artifact ``bytes`` are returned.
    """
    if isinstance(dest, (str, os.PathLike)):
        from .publish import publish_diff
        with _input_stream(old) as old_stream, _input_stream(new) as new_stream:
            return publish_diff(old_stream, new_stream, os.fspath(dest))
    with _input_stream(old) as old_stream, _input_stream(new) as new_stream:
        data, report = build_diff(old_stream, new_stream)
    if dest is None:
        return data
    for start in range(0, len(data), CHUNK):
        written = dest.write(data[start:start + CHUNK])
        require(written is None or (isinstance(written, int) and written > 0),
                'write-progress')
    return report


def apply_diff(diff, base, direction, dest=None):
    """Python entry point: apply one SKD1 artifact in ``direction``.

    ``diff`` is artifact bytes/path/stream; ``base`` is the SKT1 of the
    matching endpoint (old for ``update``, new for ``undo``).  ``dest`` is
    ``None`` (return the standard SKT1 bytes), a path-like (atomic publish of
    the standard SKT1 through the publication contract) or a binary writer
    (receive the standard SKT1 bytes).  With a writer or path the report dict
    is returned; with ``dest=None`` the SKT1 ``bytes`` are returned.
    """
    direction = normalize_direction(direction)
    if isinstance(dest, (str, os.PathLike)):
        # Path publication keeps real file identities for the same-file and
        # hard-link checks against the diff artifact and the base SKT1.
        from .publish import publish_apply
        if isinstance(diff, (str, os.PathLike)):
            diff_context = _input_stream(diff)
        elif isinstance(diff, (bytes, bytearray, memoryview)):
            diff_context = nullcontext(bytes(diff))
        else:
            diff_context = nullcontext(diff)
        with diff_context as diff_stream, _input_stream(base) as base_stream:
            return publish_apply(diff_stream, base_stream, direction,
                                 os.fspath(dest))
    data = coerce_diff_bytes(diff)
    art = parse_diff(data)
    with _input_stream(base) as base_stream:
        skr, report = apply_diff_to_skr(art, base_stream, direction)
    skt = _skt_bytes(skr)
    if dest is None:
        return skt
    for start in range(0, len(skt), CHUNK):
        written = dest.write(skt[start:start + CHUNK])
        require(written is None or (isinstance(written, int) and written > 0),
                'write-progress')
    return report


def _skt_bytes(skr):
    target = BytesIO()
    encode_skr_to_skt(skr, target)
    return target.getvalue()

