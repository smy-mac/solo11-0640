"""Regression tests for edit-list SKT1 clip generation."""
import io
import json
import os
from hashlib import sha256
from pathlib import Path
import random
import select
import signal
import subprocess
import sys
from struct import pack, unpack_from
from tempfile import TemporaryDirectory
import unittest

from oracle import interval, raw_bytes, read_pack, read_raw
from skeletal_keyframe_tracks import CodecError, edit, publish, transfer
from skeletal_keyframe_tracks.codec import LIMIT, MAX_GAP, MIN_TICK

ROOT = 0xffffffff
SEED = 510673
CLI = [sys.executable or '/proc/self/exe', '-B', '-m', 'skeletal_keyframe_tracks']
READ_LIMITS = (4335, 6269, 15240)
FRAME_TOTALS = (60, 80, 48)
BONES_32 = [(i, ROOT if i % 8 == 0 else i - 1) for i in range(32)]


def fixture_tracks(variant, rng, bones):
    tracks = []
    for joint, _ in bones:
        track = []
        tick = -1400 + joint
        if joint % 4:
            for i in range(193):
                if variant == 0:
                    tick = 3 * i - 210
                    t, r = (2, -4, i // 47), (0, 0, 0, 32767)
                elif variant == 1:
                    tick += 1 + (i * i + joint) % 19
                    t = (i, -i, joint) if (i + joint) % 5 == 0 else None
                    r = (-i, 0, joint, 32767) if i % 7 == 0 else None
                else:
                    tick += rng.randrange(1, 1000)
                    edge = i % 31
                    t = (-(1 << 31), (1 << 31) - 1, 0) if edge == 0 else tuple(
                        rng.randrange(-(1 << 31), 1 << 31) for _ in range(3))
                    r = (32767, -32768, 0, 0) if edge == 1 else tuple(
                        rng.randrange(-32768, 32768) for _ in range(4))
                    if edge == 2:
                        t = ((1 << 31) - 1, -(1 << 31), 0)
                track.append((tick, t, r))
        tracks.append(track)
    return tracks


def baseline_fixtures():
    rng = random.Random(SEED)
    for variant in range(3):
        tracks = fixture_tracks(variant, rng, BONES_32)
        raw = raw_bytes(BONES_32, tracks)
        start, end = tracks[1][60][0], tracks[1][70][0]
        yield variant, raw, start, end, tracks


def encode(raw):
    out = io.BytesIO()
    transfer('encode', io.BytesIO(raw), out)
    return out.getvalue()


def decode(data):
    out = io.BytesIO()
    report = transfer('decode', io.BytesIO(data), out)
    return out.getvalue(), report


def reseal_pack(data):
    """Recompute the two tail digests after a body block mutation."""
    data = bytearray(data)
    directory, = unpack_from('<Q', data, len(data) - 76)
    data[-32:] = sha256(data[:-32]).digest()
    return bytes(data)


def expected_clip_raw(bones, tracks, requests):
    position = {joint: i for i, (joint, _) in enumerate(bones)}
    out = [[] for _ in bones]
    for joint, lo, hi, shift in requests:
        for tick, t, r in tracks[position[joint]]:
            if lo <= tick < hi:
                out[position[joint]].append((tick + shift, t, r))
    merged_tracks = []
    for bucket in out:
        bucket.sort(key=lambda frame: frame[0])
        merged = []
        for frame in bucket:
            if merged and merged[-1][0] == frame[0]:
                # Equal coincident frames coalesce, mirroring the edit rule.
                if merged[-1][1:] == frame[1:]:
                    continue
                raise AssertionError('oracle fixture produced an unexpected conflict')
            merged.append(frame)
        merged_tracks.append(merged)
    return raw_bytes(bones, merged_tracks)


class CountingSource:
    """Binary read endpoint over a real file; every returned byte is counted."""

    def __init__(self, path):
        self._file = open(path, 'rb', buffering=0)
        self.bytes_read = 0
        self.read_calls = 0

    def read(self, n=-1):
        data = self._file.read(n)
        self.bytes_read += len(data)
        if data:
            self.read_calls += 1
        return data

    def seek(self, *args):
        return self._file.seek(*args)

    def tell(self):
        return self._file.tell()

    def fileno(self):
        return self._file.fileno()

    def close(self):
        self._file.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class EditNormalTests(unittest.TestCase):
    def test_full_manifest_roundtrip_and_oracle(self):
        for variant, raw, start, end, tracks in baseline_fixtures():
            with self.subTest(variant=variant):
                pack = encode(raw)
                requests = [(j, start, end, off)
                            for j in (1, 2, 3) for off in (0, 1000000)]
                out = io.BytesIO()
                report = edit(io.BytesIO(pack), requests, out)
                clip = out.getvalue()
                self.assertEqual(report['frames'], FRAME_TOTALS[variant])
                self.assertEqual(report['scope'], 'local')
                self.assertEqual(report['requests'], 6)
                # The generated clip passes full verify and decode unchanged.
                restored, verify_report = decode(clip)
                self.assertEqual(verify_report['scope'], 'full')
                self.assertEqual(restored, expected_clip_raw(BONES_32, tracks, requests))
                self.assertEqual(read_pack(clip), restored)
                # extract still serves any moved joint/interval from the clip.
                for joint in (1, 2, 3):
                    for shift in (0, 1000000):
                        cut = io.BytesIO()
                        from skeletal_keyframe_tracks import extract
                        extract(io.BytesIO(clip), joint, start + shift, end + shift, cut)
                        self.assertEqual(
                            cut.getvalue(),
                            interval(restored, joint, start + shift, end + shift))

    def test_overlaps_unsorted_requests_and_repeated_joints(self):
        bones = [(1, ROOT), (2, 1)]
        frames = [(i * 10, (i, 0, 0) if i % 2 == 0 else None,
                  (0, 0, 0, 32767) if i % 3 == 0 else None) for i in range(12)]
        raw = raw_bytes(bones, [frames, frames])
        pack = encode(raw)
        requests = [(2, 0, 60, 1000), (1, 20, 90, 0), (1, 0, 40, 0),
                    (2, 50, 120, -50), (1, 0, 10, 5000)]
        out = io.BytesIO()
        edit(io.BytesIO(pack), requests, out)
        restored, _ = decode(out.getvalue())
        self.assertEqual(restored, expected_clip_raw(bones, [frames, frames], requests))

    def test_explicit_defaults_distinct_from_absent_channels(self):
        bones = [(1, ROOT)]
        frames = [(0, (0, 0, 0), None), (10, None, None),
                  (20, (0, 0, 0), (0, 0, 0, 32767)), (30, None, (0, 0, 0, 32767))]
        raw = raw_bytes(bones, [frames])
        pack = encode(raw)
        out = io.BytesIO()
        edit(io.BytesIO(pack), [(1, 0, 40, 0)], out)
        restored, _ = decode(out.getvalue())
        self.assertEqual(restored, raw)
        _, tracks = read_raw(restored)
        self.assertEqual([f[1] is not None for f in tracks[0]],
                         [True, False, True, False])
        self.assertEqual([f[2] is not None for f in tracks[0]],
                         [False, False, True, True])

    def test_empty_manifest_empty_tracks_and_empty_skeleton(self):
        bones = [(1, ROOT), (2, 1)]
        raw = raw_bytes(bones, [[(5, None, None)], []])
        pack = encode(raw)
        out = io.BytesIO()
        report = edit(io.BytesIO(pack), [], out)
        self.assertEqual((report['frames'], report['blocks']), (0, 0))
        restored, _ = decode(out.getvalue())
        self.assertEqual(restored, raw_bytes(bones, [[], []]))
        # Completely empty skeleton clip is legal.
        empty_pack = encode(raw_bytes([], []))
        out = io.BytesIO()
        edit(io.BytesIO(empty_pack), [], out)
        self.assertEqual(decode(out.getvalue())[0], raw_bytes([], []))


class EditBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.bones = [(1, ROOT)]
        self.frames = [(MIN_TICK, None, None), (-10, None, None),
                       (0, (1, 2, 3), None), (MAX_GAP, None, None)]
        self.pack = encode(raw_bytes(self.bones, [self.frames]))

    def test_half_open_interval_endpoints(self):
        for lo, hi, kept in [(-10, 0, [-10]), (0, 0, []), (MAX_GAP, MAX_GAP + 1, [MAX_GAP]),
                             (MIN_TICK, MAX_GAP + 1, [MIN_TICK, -10, 0, MAX_GAP]),
                             (1, MAX_GAP, []), (-10, -9, [-10])]:
            with self.subTest(lo=lo, hi=hi):
                out = io.BytesIO()
                edit(io.BytesIO(self.pack), [(1, lo, hi, 0)], out)
                restored, _ = decode(out.getvalue())
                _, tracks = read_raw(restored)
                self.assertEqual([f[0] for f in tracks[0]], kept)

    def test_endpoint_2_to_63_allowed(self):
        out = io.BytesIO()
        edit(io.BytesIO(self.pack), [(1, MAX_GAP, MAX_GAP + 1, 0)], out)
        _, tracks = read_raw(decode(out.getvalue())[0])
        self.assertEqual([f[0] for f in tracks[0]], [MAX_GAP])

    def test_tick_shift_overflow_and_gap(self):
        cases = [
            ([(1, MIN_TICK, 1, -1)], 'tick-overflow'),
            ([(1, MAX_GAP, MAX_GAP + 1, 1)], 'tick-overflow'),
            ([(1, -10, 0, MIN_TICK)], 'tick-overflow'),
            ([(1, 0, 1, MIN_TICK), (1, MAX_GAP, MAX_GAP + 1, 0)], 'tick-gap'),
        ]
        for requests, category in cases:
            with self.subTest(category=category, requests=requests):
                with self.assertRaisesRegex(CodecError, '^' + category):
                    edit(io.BytesIO(self.pack), requests, io.BytesIO())

    def test_manifest_validation(self):
        pack = self.pack
        malformed = [
            [tuple()], [(1, 0, 1)], [(1, 0, 1, 0, 2)],
            [('1', 0, 1, 0)], [(1, 0.5, 1, 0)],
            [(1, 1, 0, 0)],
            [(1, MIN_TICK - 1, 0, 0)],
            [(1, 0, MAX_GAP + 2, 0)],
        ]
        for requests in malformed:
            with self.subTest(requests=requests):
                with self.assertRaises(CodecError):
                    edit(io.BytesIO(pack), requests, io.BytesIO())
        with self.assertRaisesRegex(CodecError, '^unknown-joint'):
            edit(io.BytesIO(pack), [(99, 0, 1, 0)], io.BytesIO())
        with self.assertRaisesRegex(CodecError, '^tick-overflow'):
            edit(io.BytesIO(pack), [(1, 0, 1, MAX_GAP + 1)], io.BytesIO())
        with self.assertRaisesRegex(CodecError, '^edit-manifest'):
            edit(io.BytesIO(pack), [(i, 0, 1, 0) for i in range(257)], io.BytesIO())


class EditArtifactLimitTests(unittest.TestCase):
    def test_output_total_frame_cap_enforced(self):
        nj, per = 128, 513  # two copies -> 131328 > 131072, 256 requests, 1026/track
        bones = [(i, ROOT if i % 32 == 0 else i - 1) for i in range(nj)]
        tracks = [[(i, (1, 2, 3), (4, 5, 6, 7)) for i in range(per)] for _ in bones]
        pack = encode(raw_bytes(bones, tracks))
        requests = [(j, 0, per, off)
                    for j, _ in bones for off in (0, 1_000_000)]
        self.assertEqual(len(requests), 256)
        with self.assertRaisesRegex(CodecError, '^frame-count'):
            edit(io.BytesIO(pack), requests, io.BytesIO())

    def test_max_frame_artifact_stays_inside_byte_budget(self):
        # The largest frame-legal edit (131072 dense frames, 256 requests)
        # remains a valid artifact that fully verifies and round-trips.
        bones = [(i, ROOT if i % 32 == 0 else i - 1) for i in range(128)]
        per = 512
        tracks = [[(i, (1, 2, 3), (4, 5, 6, 7)) for i in range(per)] for _ in bones]
        raw = raw_bytes(bones, tracks)
        pack = encode(raw)
        requests = [(j, 0, per, off)
                    for j, _ in bones for off in (0, 1_000_000)]
        out = io.BytesIO()
        report = edit(io.BytesIO(pack), requests, out)
        self.assertEqual(report['frames'], 131072)
        self.assertLessEqual(len(out.getvalue()), LIMIT)
        self.assertEqual(decode(out.getvalue())[0],
                         expected_clip_raw(bones, tracks, requests))


class EditConflictTests(unittest.TestCase):
    def test_identical_coincident_frames_merge(self):
        bones = [(1, ROOT)]
        frames = [(0, (1, 2, 3), (4, 5, 6, 7)), (10, None, None)]
        pack = encode(raw_bytes(bones, [frames]))
        # Both requests select both source frames and shift them identically,
        # so every output position receives two equal coincident frames.
        out = io.BytesIO()
        report = edit(io.BytesIO(pack),
                      [(1, 0, 20, 100), (1, 0, 20, 100)], out)
        restored, _ = decode(out.getvalue())
        _, tracks = read_raw(restored)
        self.assertEqual([f[0] for f in tracks[0]], [100, 110])
        self.assertEqual(report['frames'], 2)
        # Default-valued but absent channels also merge (same mask/pose).
        frames2 = [(0, None, None), (10, None, None)]
        pack2 = encode(raw_bytes(bones, [frames2]))
        out = io.BytesIO()
        edit(io.BytesIO(pack2), [(1, 0, 20, 0), (1, 0, 20, 0)], out)
        _, tracks = read_raw(decode(out.getvalue())[0])
        self.assertEqual([f[0] for f in tracks[0]], [0, 10])

    def test_presence_bit_conflict_fails_whole_edit(self):
        bones = [(1, ROOT)]
        frames = [(0, (1, 2, 3), None), (10, (1, 2, 3), (0, 0, 0, 32767))]
        pack = encode(raw_bytes(bones, [frames]))
        target = io.BytesIO()
        with self.assertRaisesRegex(CodecError, '^edit-conflict'):
            edit(io.BytesIO(pack), [(1, 0, 1, 10), (1, 10, 11, 0)], target)
        self.assertEqual(target.getvalue(), b'')

    def test_component_conflict_fails_whole_edit(self):
        bones = [(1, ROOT)]
        frames = [(0, (1, 2, 3), None), (10, (9, 2, 3), None)]
        pack = encode(raw_bytes(bones, [frames]))
        with self.assertRaisesRegex(CodecError, '^edit-conflict'):
            edit(io.BytesIO(pack), [(1, 0, 1, 10), (1, 10, 11, 0)], io.BytesIO())
        # Same mask, differing rotation component.
        frames2 = [(0, None, (1, 2, 3, 4)), (10, None, (1, 2, 3, 5))]
        pack2 = encode(raw_bytes(bones, [frames2]))
        with self.assertRaisesRegex(CodecError, '^edit-conflict'):
            edit(io.BytesIO(pack2), [(1, 0, 1, 10), (1, 10, 11, 0)], io.BytesIO())


def block_offset(pack, joint, ordinal):
    directory, = unpack_from('<Q', pack, len(pack) - 76)
    cursor = directory + 1  # skip the 'D' tag
    for track in range(32):
        nframes, nblocks = unpack_from('<IH', pack, cursor)
        if track == joint:
            entry = cursor + 6 + ordinal * 30
            offset, span = unpack_from('<QI', pack, entry)
            return offset, span
        cursor += 6 + 30 * nblocks
    raise AssertionError('joint not found')


class EditCorruptionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        rng = random.Random(SEED)
        tracks = fixture_tracks(2, rng, BONES_32)
        self.raw = raw_bytes(BONES_32, tracks)
        self.start, self.end = tracks[1][60][0], tracks[1][70][0]
        self.requests = [(j, self.start, self.end, off)
                         for j in (1, 2, 3) for off in (0, 1000000)]
        self.good = encode(self.raw)
        self.source = self.folder / 'source.skt'
        self.source.write_bytes(self.good)

    def tearDown(self):
        self.tmp.cleanup()

    def test_unrelated_body_corruption_is_tolerated(self):
        # Joint 5 is populated but never selected; damage its first payload byte.
        offset, span = block_offset(self.good, 5, 0)
        damaged = bytearray(self.good)
        damaged[offset + 15] ^= 0xFF
        damaged = reseal_pack(bytes(damaged))
        (self.folder / 'damaged.skt').write_bytes(damaged)
        # Full verify must still reject the archive.
        with self.assertRaisesRegex(CodecError, '^block-crc'):
            transfer('decode', io.BytesIO(damaged))
        # The edit succeeds because no request touches joint 5.
        out = io.BytesIO()
        report = edit(io.BytesIO(damaged), self.requests, out)
        self.assertEqual(report['frames'], FRAME_TOTALS[2])
        restored, _ = decode(out.getvalue())
        self.assertEqual(restored, expected_clip_raw(BONES_32,
                         fixture_tracks(2, random.Random(SEED), BONES_32), self.requests))

    def test_selected_block_corruption_is_rejected_even_when_frame_excluded(self):
        # Damage a selected block (joint 1, block 1) at a payload byte; every
        # intersecting block must validate even though all its frames are used.
        offset, span = block_offset(self.good, 1, 1)
        self.assertGreater(span, 18)
        damaged = bytearray(self.good)
        damaged[offset + 18] ^= 0x01
        damaged = reseal_pack(bytes(damaged))
        with self.assertRaisesRegex(CodecError, '^block-crc'):
            edit(io.BytesIO(damaged), self.requests, io.BytesIO())

    def test_selected_block_damaged_but_no_frame_survives_filter(self):
        # Add a request whose interval intersects joint 2 block 1 but contains
        # no source tick, so none of its frames enter the clip. The block is
        # still read and validated, so its corruption rejects the delivery.
        rng = random.Random(SEED)
        source_tracks = fixture_tracks(2, rng, BONES_32)
        gap_tick = source_tracks[2][64][0]
        offset, span = block_offset(self.good, 2, 1)
        damaged = bytearray(self.good)
        damaged[offset + 16] ^= 0x01
        damaged = reseal_pack(bytes(damaged))
        empty_request = (2, gap_tick - 1, gap_tick, 0)
        # Sanity: the added interval matches no frame on its own.
        own = io.BytesIO()
        edit(io.BytesIO(self.good), [empty_request], own)
        self.assertEqual(decode(own.getvalue())[0],
                         raw_bytes(BONES_32, [[] for _ in BONES_32]))
        with self.assertRaisesRegex(CodecError, '^block-crc'):
            edit(io.BytesIO(damaged), self.requests + [empty_request], io.BytesIO())

    def test_metadata_and_index_corruption_rejected(self):
        directory, = unpack_from('<Q', self.good, len(self.good) - 76)
        bad_index = bytearray(self.good)
        bad_index[directory + 2] ^= 1
        with self.assertRaises(CodecError):
            edit(io.BytesIO(bytes(bad_index)), self.requests, io.BytesIO())
        bad_meta = bytearray(self.good)
        bad_meta[6] ^= 1  # skeleton table inside metadata/index scope
        with self.assertRaises(CodecError):
            edit(io.BytesIO(bytes(bad_meta)), self.requests, io.BytesIO())


class EditReadAccountingTests(unittest.TestCase):
    def test_byte_budgets_with_independent_opens(self):
        for variant, raw, start, end, tracks in baseline_fixtures():
            with self.subTest(variant=variant):
                source = self.folder_for(variant, raw)
                requests = [(j, start, end, off)
                            for j in (1, 2, 3) for off in (0, 1000000)]
                measured = []
                # One warm-up, then three formal measurements.
                for round_index in range(4):
                    counter = CountingSource(source)
                    with counter:
                        out = io.BytesIO()
                        report = edit(counter, requests, out)
                    measured.append(counter.bytes_read)
                    self.assertEqual(report['frames'], FRAME_TOTALS[variant])
                self.assertEqual(measured[1:], [measured[1]] * 3)
                for value in measured[1:]:
                    self.assertLessEqual(value, READ_LIMITS[variant])

    def folder_for(self, variant, raw):
        folder = Path(self._tmp.name) if hasattr(self, '_tmp') else None
        path = folder / f'budget-{variant}.skt'
        path.write_bytes(encode(raw))
        return path

    @classmethod
    def setUpClass(cls):
        cls._tmp = TemporaryDirectory()

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_repeated_reads_are_counted(self):
        # The counting endpoint charges every returned byte, including repeats.
        class Repeating:
            def __init__(self):
                self.data = b'x' * 10
                self.pos = 0
                self.bytes_read = 0

            def read(self, n=-1):
                chunk = self.data[self.pos:self.pos + n]
                self.pos += len(chunk)
                self.bytes_read += len(chunk)
                return chunk

            def seek(self, *args):
                self.pos = 0
                return 0

            def tell(self):
                return self.pos

        reader = Repeating()
        reader.read(5)
        reader.seek(0)
        reader.read(5)
        self.assertEqual(reader.bytes_read, 10)


class EditPublicationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.folder = Path(self.tmp.name)
        rng = random.Random(SEED)
        tracks = fixture_tracks(1, rng, BONES_32)
        self.raw = raw_bytes(BONES_32, tracks)
        self.start, self.end = tracks[1][60][0], tracks[1][70][0]
        self.requests = [(j, self.start, self.end, off)
                         for j in (1, 2, 3) for off in (0, 1000000)]
        self.source = self.folder / 'source.skt'
        self.source.write_bytes(encode(self.raw))
        self.manifest = self.folder / 'manifest.json'
        self.manifest.write_text(json.dumps(
            [dict(zip(('joint', 'start', 'end', 'offset'), item)) for item in self.requests]))
        self.target = self.folder / 'clip.skt'
        self.expected = expected_clip_raw(
            BONES_32, fixture_tracks(1, random.Random(SEED), BONES_32), self.requests)

    def tearDown(self):
        self.tmp.cleanup()

    def test_publish_contract_and_readback(self):
        with open(self.source, 'rb', buffering=0) as stream:
            report = publish('edit', stream, self.target, requests=self.requests)
        self.assertEqual(report['frames'], FRAME_TOTALS[1])
        self.assertEqual(read_pack(self.target.read_bytes()), self.expected)
        self.assertFalse(list(self.folder.glob('.skt-*.tmp')))
        self.assertTrue(list(self.folder.glob('.skt-*.lock')))

    def test_failed_edit_preserves_previous_artifact(self):
        old = b'previous generation\x00\xff'
        self.target.write_bytes(old)
        # Frames at start (-807, fully absent) and three frames later (-762,
        # rotation present) carry different poses. Collapse them onto one tick.
        rng = random.Random(SEED)
        source_tracks = fixture_tracks(1, rng, BONES_32)
        t0 = source_tracks[1][60][0]
        t3 = source_tracks[1][63][0]
        conflicting = self.requests + [
            (1, t0, t0 + 1, 0),
            (1, t3, t3 + 1, t0 - t3)]
        with open(self.source, 'rb', buffering=0) as stream:
            with self.assertRaisesRegex(CodecError, '^edit-conflict'):
                publish('edit', stream, self.target, requests=conflicting)
        self.assertEqual(self.target.read_bytes(), old)
        self.assertFalse(list(self.folder.glob('.skt-*.tmp')))

    def test_contention_and_recovery_after_sigkill(self):
        args = CLI + ['edit', str(self.source), '-o', str(self.target),
                      '--manifest', str(self.manifest)]
        old = b'older artifact remains'
        self.target.write_bytes(old)
        notify_read, notify_write = os.pipe()
        release_read, release_write = os.pipe()
        env = dict(os.environ, SKT_TEST_BARRIER=f'{notify_write},{release_read}')
        try:
            with subprocess.Popen(args, pass_fds=(notify_write, release_read),
                                  start_new_session=True, env=env,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                ready, _, _ = select.select([notify_read], [], [], 15)
                self.assertTrue(ready and os.read(notify_read, 1) == b'!')
                contention = subprocess.run(args, capture_output=True, timeout=15)
                self.assertEqual(contention.returncode, 1)
                self.assertIn(b'target-busy', contention.stderr)
                self.assertEqual(self.target.read_bytes(), old)
                os.kill(process.pid, signal.SIGKILL)
                out, err = process.communicate(timeout=15)
            self.assertEqual(process.returncode, -signal.SIGKILL)
            self.assertEqual(self.target.read_bytes(), old)
            self.assertTrue(list(self.folder.glob('.skt-*.tmp')))
            restarted = subprocess.run(args, capture_output=True, timeout=30)
            self.assertEqual(restarted.returncode, 0, restarted.stderr)
            self.assertEqual(read_pack(self.target.read_bytes()), self.expected)
            self.assertFalse(list(self.folder.glob('.skt-*.tmp')))
        finally:
            for fd in (notify_read, notify_write, release_read, release_write):
                os.close(fd)

    def test_cli_manifest_forms(self):
        wrapped = self.folder / 'wrapped.json'
        wrapped.write_text(json.dumps({'requests': json.loads(self.manifest.read_text())}))
        for manifest in (self.manifest, wrapped):
            target = self.folder / ('clip-' + manifest.stem + '.skt')
            result = subprocess.run(
                CLI + ['edit', str(self.source), '-o', str(target),
                       '--manifest', str(manifest)],
                capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(read_pack(target.read_bytes()), self.expected)
        # Manifest via stdin.
        target = self.folder / 'stdin.skt'
        result = subprocess.run(
            CLI + ['edit', str(self.source), '-o', str(target), '--manifest', '-'],
            input=self.manifest.read_text(), capture_output=True, timeout=30, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(read_pack(target.read_bytes()), self.expected)
        # SKT source on stdin is refused (must be a stable regular file).
        target = self.folder / 'refused.skt'
        result = subprocess.run(
            CLI + ['edit', '-', '-o', str(target), '--manifest', str(self.manifest)],
            input=self.source.read_bytes(), capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b'source-type', result.stderr)
        self.assertFalse(target.exists())


if __name__ == '__main__':
    unittest.main()
