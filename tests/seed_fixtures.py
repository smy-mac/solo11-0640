"""Deterministic seed-510673 offline animations shared by the space regression
tool and the unittest contract suite.

The generator is the baseline generation order used by
``tools/verify_baseline.py``: 32 joints, 24 non-empty tracks (joints whose id
is not divisible by four), 193 frames per non-empty track, three variants in
generation order.  ``oracle`` is the independent array interpreter shipped in
``tests/oracle.py``.
"""
import io
import random
from hashlib import sha256

import oracle

SEED = 510673
JOINTS = 32
POPULATED_TRACKS = 24
FRAMES_PER_TRACK = 193
BLOCKS_PER_TRACK = (FRAMES_PER_TRACK + 63) // 64
TOTAL_BLOCK_EVENTS = POPULATED_TRACKS * BLOCKS_PER_TRACK  # 96
TOTAL_FRAMES = POPULATED_TRACKS * FRAMES_PER_TRACK        # 4632

# Peak private-staging logical-length ceilings for the three animations,
# in baseline generation order (bytes).
STAGING_LIMITS = (1024, 8192, 98304)
# Fixed ceiling for application memory holding restore-pending records.
RESTORE_MEM_CEILING = 64 << 10
# Cycling per-return upper bounds of the non-addressable binary read end.
READ_CAPS = (1, 17, 257, 4093, 65536)

# Independent reference sizes measured from the frozen format generator.
REFERENCE_RAW_SIZES = (134718, 58554, 134718)
REFERENCE_SKT_SIZES = (13221, 21785, 140523)


def build_raw_variants():
    """Return ``(bones, [raw_skr1_bytes x 3])`` in baseline generation order."""
    rng = random.Random(SEED)
    bones = [(i, 0xffffffff if i % 8 == 0 else i - 1) for i in range(JOINTS)]
    variants = []
    for variant in range(3):
        tracks = []
        for joint, _ in bones:
            track = []
            tick = -1400 + joint
            if joint % 4:
                for i in range(FRAMES_PER_TRACK):
                    if variant == 0:
                        tick = 3 * i - 210
                        translation = (2, -4, i // 47)
                        rotation = (0, 0, 0, 32767)
                    elif variant == 1:
                        tick += 1 + (i * i + joint) % 19
                        translation = (i, -i, joint) if (i + joint) % 5 == 0 else None
                        rotation = (-i, 0, joint, 32767) if i % 7 == 0 else None
                    else:
                        tick += rng.randrange(1, 1000)
                        edge = i % 31
                        if edge == 0:
                            translation = (-(1 << 31), (1 << 31) - 1, 0)
                        else:
                            translation = tuple(
                                rng.randrange(-(1 << 31), 1 << 31) for _ in range(3))
                        if edge == 1:
                            rotation = (32767, -32768, 0, 0)
                        else:
                            rotation = tuple(
                                rng.randrange(-32768, 32768) for _ in range(4))
                        if edge == 2:
                            translation = ((1 << 31) - 1, -(1 << 31), 0)
                    track.append((tick, translation, rotation))
            tracks.append(track)
        variants.append(oracle.raw_bytes(bones, tracks))
    return bones, variants


def encode_pack(raw, transfer):
    """Encode canonical SKR1 bytes into SKT1 through the existing library entry."""
    output = io.BytesIO()
    result = transfer('encode', io.BytesIO(raw), output)
    return output.getvalue(), result


def build_case_set(transfer):
    """Build the six measured inputs plus frozen error vectors.

    Each case dict carries the reference raw SKR1, the frozen SKT1, the
    last-byte-lowest-bit-flip copy and the expected first-error tuples for
    the summary corruption and an appended trailing byte.
    """
    _, raws = build_raw_variants()
    cases = []
    for variant, raw in enumerate(raws):
        skt, encode_result = encode_pack(raw, transfer)
        assert len(raw) == REFERENCE_RAW_SIZES[variant]
        assert len(skt) == REFERENCE_SKT_SIZES[variant]
        # Independent interpreter must recover the exact reference animation.
        assert oracle.read_pack(skt) == raw
        assert encode_result['raw_sha256'] == sha256(raw).hexdigest()
        bad = bytearray(skt)
        bad[-1] ^= 1
        cases.append(dict(
            variant=variant,
            raw=raw,
            skt=skt,
            bad=bytes(bad),
            trailing=skt + b'x',
            raw_sha256=sha256(raw).hexdigest(),
            bad_error=('wire-sha256', len(skt) - 32),
            trailing_error=('trailing-data', len(skt)),
        ))
    return cases


class CappedReader:
    """Non-addressable sequential binary read end with cycling return caps.

    Only ``read`` is exposed; there is no seek/tell/fileno.  Every call's
    returned length is bounded by the next cap in ``READ_CAPS`` and by the
    requested ``n``.  The underlying bytes are consumed exactly once.
    """

    def __init__(self, data, caps=READ_CAPS):
        self._data = bytes(data)
        self._pos = 0
        self._step = 0
        self.caps = tuple(caps)
        self.max_request = 0
        self.read_calls = 0

    def read(self, n=-1):
        if n is None or n < 0:
            n = len(self._data) - self._pos
        self.max_request = max(self.max_request, n)
        self.read_calls += 1
        cap = self.caps[self._step % len(self.caps)]
        self._step += 1
        available = len(self._data) - self._pos
        count = min(cap, n, available)
        if count <= 0:
            return b''
        chunk = self._data[self._pos:self._pos + count]
        self._pos += count
        return chunk
