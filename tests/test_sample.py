"""Offline regression for batch pose sampling (SKT1 -> standalone SKT1)."""
import io
import json
import os
from pathlib import Path
import random
import select
import signal
import subprocess
import sys
from struct import unpack_from
from tempfile import TemporaryDirectory
import unittest

from oracle import raw_bytes, read_pack, read_raw
from skeletal_keyframe_tracks import CodecError, extract, publish, sample, transfer

ROOT = 0xffffffff
SEED = 510673
SELECTED = (1, 2, 3)
FRAME_PICKS = (65, 66, 191, 192)
READ_CAP = 17
READ_BUDGET = (4600, 7150, 16000)
CLI = [sys.executable or '/proc/self/exe', '-B', '-m', 'skeletal_keyframe_tracks']


def baseline_fixtures():
    """The three seed-510673 repository baseline animations."""
    rng = random.Random(SEED)
    bones = [(i, 0xffffffff if i % 8 == 0 else i - 1) for i in range(32)]
    for variant in range(3):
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
        yield bones, tracks


def encode_fixture(bones, tracks):
    pack = io.BytesIO()
    transfer('encode', io.BytesIO(raw_bytes(bones, tracks)), pack)
    return pack.getvalue()


def independent_samples(pack_data, joints, ticks):
    """Reference pose sampling straight from the decoded SKR1 array model."""
    decoded_bones, decoded_tracks = read_raw(read_pack(pack_data))
    position = {joint: i for i, (joint, _) in enumerate(decoded_bones)}
    expected = {}
    for joint in joints:
        latest = {}
        frames = decoded_tracks[position[joint]]
        for tick in sorted(ticks):
            for frame in frames:
                if frame[0] > tick:
                    break
                if frame[1] is not None:
                    latest[(joint, 0)] = frame[1]
                if frame[2] is not None:
                    latest[(joint, 1)] = frame[2]
            expected[(joint, tick)] = (
                latest.get((joint, 0)), latest.get((joint, 1)))
    return expected


class CappedReader(io.BytesIO):
    """Source reader that never returns more than 17 bytes per call."""

    def __init__(self, data):
        super().__init__(data)
        self.bytes_returned = 0

    def read(self, n=-1):
        cap = n if n is not None and 0 <= n < READ_CAP else READ_CAP
        part = super().read(cap)
        self.bytes_returned += len(part)
        return part


def joint_first_block_crc(pack_data, track_index):
    directory, = unpack_from('<Q', pack_data, len(pack_data) - 76)
    cursor = directory + 1
    for track in range(track_index + 1):
        count, size = unpack_from('<IH', pack_data, cursor)
        cursor += 6
        if track == track_index:
            offset, span = unpack_from('<QI', pack_data, cursor)
            return offset + span - 1
        cursor += 30 * size
    raise AssertionError('track not found')


class SampleContentTests(unittest.TestCase):
    def test_baseline_content_and_read_budget(self):
        measured = []
        for variant, (bones, tracks) in enumerate(baseline_fixtures()):
            pack_data = encode_fixture(bones, tracks)
            ticks = [tracks[1][k][0] for k in FRAME_PICKS]
            expected = independent_samples(pack_data, SELECTED, ticks)
            # One warm-up, then three independent source opens; take the maximum.
            sample(io.BytesIO(pack_data), list(SELECTED), ticks, io.BytesIO())
            totals = []
            for _ in range(3):
                reader = CappedReader(pack_data)
                output = io.BytesIO()
                status = sample(reader, list(reversed(SELECTED)), list(reversed(ticks)), output)
                totals.append(reader.bytes_returned)
                artifact = output.getvalue()
            self.assertEqual(max(totals), min(totals))
            self.assertLessEqual(max(totals), READ_BUDGET[variant])
            measured.append(max(totals))
            self.assertEqual(status['scope'], 'local')
            self.assertEqual((status['joints'], status['frames'], status['selected']),
                             (32, 12, list(reversed(SELECTED))))
            # The artifact must pass full verification and decode losslessly.
            verified = transfer('decode', io.BytesIO(artifact))
            self.assertEqual(verified['raw_sha256'], status['raw_sha256'])
            got_bones, got_tracks = read_raw(read_pack(artifact))
            self.assertEqual(got_bones, bones)
            populated = [(i, len(frames)) for i, frames in enumerate(got_tracks) if frames]
            self.assertEqual(populated, [(1, 4), (2, 4), (3, 4)])
            position = {joint: i for i, (joint, _) in enumerate(got_bones)}
            for joint in SELECTED:
                frames = got_tracks[position[joint]]
                self.assertEqual([frame[0] for frame in frames], sorted(ticks))
                for frame, tick in zip(frames, sorted(ticks)):
                    want_t, want_r = expected[(joint, tick)]
                    self.assertEqual(frame[0], tick)
                    self.assertEqual(frame[1] is not None, want_t is not None)
                    self.assertEqual(frame[2] is not None, want_r is not None)
                    if want_t is not None:
                        self.assertEqual(frame[1], want_t)
                    if want_r is not None:
                        self.assertEqual(frame[2], want_r)
            # The sampled tracks must be reviewable through the existing extract entry point.
            cut = io.BytesIO()
            cut_report = extract(io.BytesIO(artifact), 1, ticks[0], ticks[-1] + 1, cut)
            self.assertEqual(cut_report['scope'], 'local')
            _, cut_tracks = read_raw(cut.getvalue())
            self.assertEqual([frame[0] for frame in cut_tracks[position[1]]], sorted(ticks))
        self.assertEqual(len(measured), 3)

    def test_extension_bytes_are_preserved(self):
        from test_codec import with_extension
        ext = b'\2\3\0\1\0\0'
        extended = with_extension(ext)
        # Golden frames sit at ticks -2 and 9; sampling tick 4 inherits history.
        output = io.BytesIO()
        status = sample(io.BytesIO(extended), [1, 2], [4], output)
        artifact = output.getvalue()
        transfer('decode', io.BytesIO(artifact))
        self.assertIn(ext, artifact[:unpack_from('<Q', artifact, len(artifact) - 76)[0]])
        self.assertEqual(status['frames'], 2)

    def test_empty_tracks_and_never_written_channels(self):
        bones = [(1, ROOT), (2, ROOT), (3, ROOT)]
        tracks = [[(5, None, None), (10, (1, 2, 3), None), (20, None, (-1, -2, -3, 1))],
                  [],
                  [(7, (9, 8, 7), (6, 5, 4, 3))]]
        pack = encode_fixture(bones, tracks)
        ticks = [0, 5, 9, 10, 15, 20, 100]
        output = io.BytesIO()
        status = sample(io.BytesIO(pack), [1, 2, 3], ticks, output)
        self.assertEqual(status['frames'], 21)
        _, got = read_raw(read_pack(output.getvalue()))
        want_joint1 = {
            0: (None, None), 5: (None, None), 9: (None, None),
            10: ((1, 2, 3), None), 15: ((1, 2, 3), None),
            20: ((1, 2, 3), (-1, -2, -3, 1)),
            100: ((1, 2, 3), (-1, -2, -3, 1))}
        for frame in got[0]:
            self.assertEqual((frame[1], frame[2]), want_joint1[frame[0]])
        self.assertEqual([frame[0] for frame in got[1]], ticks)
        self.assertTrue(all(frame[1] is None and frame[2] is None for frame in got[1]))
        for frame in got[2]:
            if frame[0] < 7:
                self.assertEqual((frame[1], frame[2]), (None, None))
            else:
                self.assertEqual((frame[1], frame[2]),
                                 ((9, 8, 7), (6, 5, 4, 3)))

    def test_explicit_defaults_remain_present(self):
        bones = [(1, ROOT)]
        tracks = [[(0, (0, 0, 0), (0, 0, 0, 32767))]]
        pack = encode_fixture(bones, tracks)
        output = io.BytesIO()
        sample(io.BytesIO(pack), [1], [0, 10], output)
        _, got = read_raw(read_pack(output.getvalue()))
        self.assertTrue(all(frame[1] == (0, 0, 0) and frame[2] == (0, 0, 0, 32767)
                            for frame in got[0]))


class LocalRejectionTests(unittest.TestCase):
    def test_first_block_crc_flip_local_outcomes(self):
        # File length and directory/index stay identical: only the last byte
        # of joint 1's first-block CRC has its low bit flipped.
        for variant in (0, 1):
            bones, tracks = list(baseline_fixtures())[variant]
            pack = bytearray(encode_fixture(bones, tracks))
            crc_at = joint_first_block_crc(pack, 1)
            original_length = len(pack)
            pack[crc_at] ^= 1
            self.assertEqual(len(pack), original_length)
            ticks = [tracks[1][k][0] for k in FRAME_PICKS]
            if variant == 0:
                output = io.BytesIO()
                status = sample(io.BytesIO(bytes(pack)), list(SELECTED), ticks, output)
                self.assertEqual(status['frames'], 12)
                good = encode_fixture(bones, tracks)
                good_output = io.BytesIO()
                sample(io.BytesIO(good), list(SELECTED), ticks, good_output)
                self.assertEqual(output.getvalue(), good_output.getvalue())
            else:
                with self.assertRaisesRegex(CodecError, '^block-crc'):
                    sample(io.BytesIO(bytes(pack)), list(SELECTED), ticks, io.BytesIO())
            # Full verification always notices the damaged block.
            with self.assertRaisesRegex(CodecError, '^block-crc'):
                transfer('decode', io.BytesIO(bytes(pack)))

    def test_corruption_outside_local_scope_is_ignored(self):
        bones, tracks = list(baseline_fixtures())[0]
        ticks = [tracks[1][k][0] for k in FRAME_PICKS]
        clean = encode_fixture(bones, tracks)
        # Damage a populated but unselected joint (joint 5) and joint 1's
        # never-accessed first block: both lie outside the local block union.
        for track_index in (5, 1):
            damaged = bytearray(clean)
            crc_at = joint_first_block_crc(damaged, track_index)
            damaged[crc_at] ^= 1
            output = io.BytesIO()
            status = sample(io.BytesIO(bytes(damaged)), list(SELECTED), ticks, output)
            self.assertEqual(status['frames'], 12)
            reference = io.BytesIO()
            sample(io.BytesIO(clean), list(SELECTED), ticks, reference)
            self.assertEqual(output.getvalue(), reference.getvalue())

    def test_metadata_and_index_damage_rejects(self):
        bones, tracks = list(baseline_fixtures())[0]
        ticks = [tracks[1][k][0] for k in FRAME_PICKS]
        # A flip inside the 32-byte index digest invalidates local acceptance.
        pack = bytearray(encode_fixture(bones, tracks))
        pack[-40] ^= 1
        with self.assertRaisesRegex(CodecError, '^index-sha256'):
            sample(io.BytesIO(bytes(pack)), list(SELECTED), ticks, io.BytesIO())
        with self.assertRaisesRegex(CodecError, '^truncated'):
            sample(io.BytesIO(encode_fixture(bones, tracks)[:40]),
                   list(SELECTED), ticks, io.BytesIO())


class RequestRefusalTests(unittest.TestCase):
    def setUp(self):
        bones = [(1, ROOT), (2, ROOT)]
        tracks = [[(0, (1, 2, 3), None)], []]
        self.pack = encode_fixture(bones, tracks)

    def refuse(self, joints, ticks, category):
        with self.assertRaisesRegex(CodecError, '^' + category):
            sample(io.BytesIO(self.pack), joints, ticks, io.BytesIO())

    def test_refusals(self):
        self.refuse([], [0], 'query-joints')
        self.refuse([1, 1], [0], 'query-joints')
        self.refuse([1], [], 'query-size')
        self.refuse([1], [0] * 257, 'query-size')
        self.refuse([1], [0, 0], 'query-duplicate')
        self.refuse([1], [1 << 63], 'tick-range')
        self.refuse([1], [-(1 << 63) - 1], 'tick-range')
        self.refuse([99], [0], 'unknown-joint')
        with self.assertRaisesRegex(CodecError, '^tick-range'):
            sample(io.BytesIO(self.pack), [1], [True], io.BytesIO())


class PublicationTests(unittest.TestCase):
    def test_publish_contract_and_recovery(self):
        bones, tracks = list(baseline_fixtures())[0]
        pack = encode_fixture(bones, tracks)
        ticks = [tracks[1][k][0] for k in FRAME_PICKS]
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            source = folder / 'clip.skt'
            target = folder / 'sampled.skt'
            source.write_bytes(pack)
            old = b'previous generation\x00\xff'
            target.write_bytes(old)
            args = CLI + ['sample', str(source), '-o', str(target)]
            for joint in SELECTED:
                args += ['--joint', str(joint)]
            for tick in ticks:
                args += ['--tick', str(tick)]
            notify_read, notify_write = os.pipe()
            release_read, release_write = os.pipe()
            env = dict(os.environ, SKT_TEST_BARRIER=f'{notify_write},{release_read}')
            try:
                with subprocess.Popen(args, pass_fds=(notify_write, release_read),
                                      start_new_session=True, env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                    ready, _, _ = select.select([notify_read], [], [], 15)
                    self.assertTrue(ready and os.read(notify_read, 1) == b'!')
                    conflict = subprocess.run(args, capture_output=True, timeout=15)
                    self.assertNotEqual(conflict.returncode, 0)
                    self.assertIn(b'target-busy', conflict.stderr)
                    self.assertEqual(target.read_bytes(), old)
                    os.kill(process.pid, signal.SIGKILL)
                    out, err = process.communicate(timeout=15)
                self.assertEqual(process.returncode, -signal.SIGKILL)
                self.assertEqual(target.read_bytes(), old)
                self.assertTrue(list(folder.glob('.skt-*.tmp')))
            finally:
                for fd in (notify_read, notify_write, release_read, release_write):
                    os.close(fd)
            restarted = subprocess.run(args, capture_output=True, timeout=15)
            self.assertEqual(restarted.returncode, 0, restarted.stderr)
            artifact = target.read_bytes()
            self.assertNotEqual(artifact, old)
            self.assertFalse(list(folder.glob('.skt-*.tmp')))
            status = json.loads(restarted.stdout)
            self.assertEqual(status['frames'], 12)
            verify = subprocess.run(CLI + ['verify', str(target)], capture_output=True, timeout=15)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            # A missing original target stays absent when the source is rejected.
            missing = folder / 'never.skt'
            bad = folder / 'broken.skt'
            bad.write_bytes(pack[:-1])
            failed = subprocess.run(CLI + ['sample', str(bad), '-o', str(missing),
                                           '--joint', '1', '--tick', '0'],
                                    capture_output=True, timeout=15)
            self.assertEqual(failed.returncode, 1)
            self.assertFalse(missing.exists())

    def test_python_publish_round_trip(self):
        bones, tracks = list(baseline_fixtures())[1]
        pack = encode_fixture(bones, tracks)
        ticks = [tracks[1][k][0] for k in FRAME_PICKS]
        with TemporaryDirectory() as directory:
            source = Path(directory) / 'in.skt'
            target = Path(directory) / 'out.skt'
            source.write_bytes(pack)
            with source.open('rb', buffering=0) as stream:
                status = publish('sample', stream, target, joints=list(SELECTED), ticks=ticks)
            self.assertEqual(status['frames'], 12)
            artifact = target.read_bytes()
            self.assertEqual(transfer('decode', io.BytesIO(artifact))['raw_sha256'],
                             status['raw_sha256'])
            cut = io.BytesIO()
            extract(io.BytesIO(artifact), 2, ticks[0], ticks[-1] + 1, cut)
            _, cut_tracks = read_raw(cut.getvalue())
            self.assertEqual(len(cut_tracks[2]), 4)


if __name__ == '__main__':
    unittest.main()
