"""Offline regression for SKD1 reversible differential artifacts.

Covers bidirectional application, the public format boundary, presence-bit
semantics (explicit default vs absent, fixed-point and quaternion signs),
version/skeleton mismatch, corruption and illegal/contradictory records,
the 3072-byte seed workload budget, I/O request bounds and publication
recovery (same-file/hard-link refusal, failed-write preservation,
target contention and SIGKILL before replace).
"""
import io
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from struct import pack

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'tools'))

import oracle
import diff_oracle as doracle
import verify_baseline as vb
from skeletal_keyframe_tracks import (CodecError, DIFF_LIMIT, apply_diff,
                                      inspect_report, make_diff, parse_diff,
                                      transfer)
from skeletal_keyframe_tracks.diff import serialize_artifact

CLI = [sys.executable or '/proc/self/exe', '-B', '-m',
       'skeletal_keyframe_tracks']
ROOT_BONES = [(1, 0xffffffff), (2, 1)]


def skt_from_raw(raw):
    out = io.BytesIO()
    transfer('encode', io.BytesIO(raw), out)
    return out.getvalue()


def skr_from_skt(data):
    out = io.BytesIO()
    transfer('decode', io.BytesIO(data), out)
    return out.getvalue()


def revise_spec(raw):
    """The exact revision mandated by the task statement (seed workload)."""
    bones, tracks = oracle.read_raw(raw)

    def toggle(translation):
        return None if translation is not None else (0, 0, 0)

    for ji, (_joint, _parent) in enumerate(bones):
        track = tracks[ji]
        if not track:
            continue
        t63, a63, r63 = track[63]
        t64, a64, r64 = track[64]
        increased = t63 + 1
        if increased < t64:
            track[63] = (increased, a63, r63)
        else:
            track[63] = (t63, toggle(a63), r63)
        track[64] = (t64, toggle(a64), r64)
    return oracle.raw_bytes(bones, tracks)


RICH_OLD = oracle.raw_bytes(ROOT_BONES, [
    [(0, None, None),
     (10, (0, 0, 0), None),
     (20, (1, -2, 3), (-32768, 32767, 1, -1)),
     (30, None, (0, 0, 0, 32767))],
    [(5, (1, 1, 1), None)],
])
RICH_NEW = oracle.raw_bytes(ROOT_BONES, [
    [(0, (0, 0, 0), None),
     (10, None, None),
     (21, (1, -2, 3), (-32768, 32767, 1, -1)),
     (30, None, (32767, -32768, 0, 0)),
     (40, (5, 6, 7), (0, 0, 0, 32767))],
    [],
])


class DiffSemanticsTests(unittest.TestCase):
    def assertRoundTrips(self, old_raw, new_raw, *, budget=None):
        old_skt = skt_from_raw(old_raw)
        new_skt = skt_from_raw(new_raw)
        data = make_diff(io.BytesIO(old_skt), io.BytesIO(new_skt))
        self.assertIsInstance(data, bytes)
        if budget is not None:
            self.assertLessEqual(len(data), budget)
        # Independent stdlib parser/applier cross-check.
        parsed = doracle.read_diff(data)
        old_bones, old_tracks = oracle.read_raw(old_raw)
        new_bones, new_tracks = oracle.read_raw(new_raw)
        self.assertEqual(parsed['bones'], old_bones == new_bones and old_bones)
        fwd = doracle.apply_diff_oracle(parsed, old_tracks, 'update')
        self.assertEqual(oracle.raw_bytes(parsed['bones'], fwd), new_raw)
        back = doracle.apply_diff_oracle(parsed, new_tracks, 'undo')
        self.assertEqual(oracle.raw_bytes(parsed['bones'], back), old_raw)
        # Library entry points through standard SKT1.
        updated_skt = apply_diff(data, io.BytesIO(old_skt), 'update')
        self.assertEqual(skr_from_skt(updated_skt), new_raw)
        restored_skt = apply_diff(data, io.BytesIO(updated_skt), 'undo')
        self.assertEqual(skr_from_skt(restored_skt), old_raw)
        restored_direct = apply_diff(data, io.BytesIO(new_skt), 'undo')
        self.assertEqual(skr_from_skt(restored_direct), old_raw)
        # Writer destination + report path.
        sink = io.BytesIO()
        report = make_diff(io.BytesIO(old_skt), io.BytesIO(new_skt), sink)
        self.assertEqual(sink.getvalue(), data)
        self.assertEqual(report['bytes'], len(data))
        info = inspect_report(data)
        self.assertEqual(info['artifact_sha256'], parsed['sha256'])
        return data, report

    def test_rich_changes_preserve_bits_and_signs(self):
        self.assertRoundTrips(RICH_OLD, RICH_NEW)

    def test_empty_change_still_applicable(self):
        data, report = self.assertRoundTrips(RICH_OLD, RICH_OLD)
        self.assertLess(len(data), 2048)
        self.assertEqual(report['changes'], 0)
        art = parse_diff(data)
        self.assertEqual(art.old_sha, art.new_sha)

    def test_empty_skeleton_and_empty_tracks(self):
        empty = oracle.raw_bytes([], [])
        self.assertRoundTrips(empty, empty)
        bones = [(i, 0xffffffff if i % 8 == 0 else i - 1) for i in range(32)]
        tracks = [[] for _ in bones]
        raw = oracle.raw_bytes(bones, tracks)
        self.assertRoundTrips(raw, raw)
        # Adding frames to an all-empty skeleton.
        new_tracks = [[(i, (i, 0, 0), (0, 0, 0, 32767)) for i in range(5)]
                       if j == 3 else [] for j, _ in bones]
        new_raw = oracle.raw_bytes(bones, new_tracks)
        self.assertRoundTrips(raw, new_raw)

    def test_tick_extremes_and_full_ranges(self):
        lo, hi = -(1 << 63), (1 << 63) - 1
        old = oracle.raw_bytes(ROOT_BONES, [
            [(lo, (-(1 << 31), 0, 0), (-32768, 0, 0, 32767))],
            [(hi, (0, 0, 0), (32767, 0, 0, -32768))]])
        new = oracle.raw_bytes(ROOT_BONES, [
            [(lo + 1, (-(1 << 31), 0, 0), (-32768, 0, 0, 32767))],
            [(hi, (0, 0, 0), (32767, 0, 0, -32768))]])
        self.assertRoundTrips(old, new)

    def test_deterministic_bytes_in_process(self):
        old_skt = skt_from_raw(RICH_OLD)
        new_skt = skt_from_raw(RICH_NEW)
        first = make_diff(io.BytesIO(old_skt), io.BytesIO(new_skt))
        second = make_diff(io.BytesIO(old_skt), io.BytesIO(new_skt))
        self.assertEqual(first, second)

    def test_container_annotations_are_not_content(self):
        # The existing golden fixture plus a valid nested extension (a
        # container comment); the extension-only variant decodes to the same
        # canonical SKR1 as GOLD (asserted by test_codec.test_golden).
        import test_codec as tc
        extended = tc.with_extension(b'\2\3\0\1\0\0')
        self.assertEqual(skr_from_skt(extended), tc.RAW)
        plain = make_diff(io.BytesIO(tc.GOLD), io.BytesIO(tc.GOLD))
        annotated = make_diff(io.BytesIO(tc.GOLD), io.BytesIO(extended))
        self.assertEqual(plain, annotated)  # annotations produce no delta
        # The annotation-only artifact is still a legal applicable empty diff.
        updated = apply_diff(annotated, io.BytesIO(tc.GOLD), 'update')
        self.assertEqual(skr_from_skt(updated), tc.RAW)
        undone = apply_diff(annotated, io.BytesIO(extended), 'undo')
        self.assertEqual(skr_from_skt(undone), tc.RAW)


class SeedBudgetTests(unittest.TestCase):
    """The fixed-seed three workloads with the mandated revision."""

    def test_three_variants_under_3072_and_bidirectional(self):
        fixtures = list(vb.fixtures(oracle))
        max_size = 0
        for variant, (raw, _start, _end, _expected) in enumerate(fixtures):
            new_raw = revise_spec(raw)
            # The revised endpoint must itself satisfy tick ordering.
            _b, tracks = oracle.read_raw(new_raw)
            for track in tracks:
                ticks = [frame[0] for frame in track]
                self.assertTrue(all(a < b for a, b in zip(ticks, ticks[1:])))
            old_skt = skt_from_raw(raw)
            new_skt = skt_from_raw(new_raw)
            data = make_diff(io.BytesIO(old_skt), io.BytesIO(new_skt))
            max_size = max(max_size, len(data))
            self.assertLessEqual(
                len(data), 3072, f'variant {variant} diff {len(data)} > 3072')
            parsed = doracle.read_diff(data)
            _ob, old_tracks = oracle.read_raw(raw)
            _nb, new_tracks = oracle.read_raw(new_raw)
            self.assertEqual(
                oracle.raw_bytes(parsed['bones'],
                                 doracle.apply_diff_oracle(parsed, old_tracks, 'update')),
                new_raw)
            self.assertEqual(
                oracle.raw_bytes(parsed['bones'],
                                 doracle.apply_diff_oracle(parsed, new_tracks, 'undo')),
                raw)
            updated = apply_diff(data, io.BytesIO(old_skt), 'update')
            self.assertEqual(skr_from_skt(updated), new_raw)
            restored = apply_diff(data, io.BytesIO(updated), 'undo')
            self.assertEqual(skr_from_skt(restored), raw)
        self.assertLessEqual(max_size, 3072)


class DiffValidationTests(unittest.TestCase):
    def setUp(self):
        self.old_skt = skt_from_raw(RICH_OLD)
        self.new_skt = skt_from_raw(RICH_NEW)
        self.data = make_diff(io.BytesIO(self.old_skt), io.BytesIO(self.new_skt))

    def test_every_prefix_and_common_corruption_fails(self):
        for cut in range(len(self.data)):
            with self.subTest(cut=cut), self.assertRaises(CodecError):
                parse_diff(self.data[:cut])
        cases = [
            (bytearray(b'FAIL' + self.data[4:]), 'diff-magic'),
        ]
        for mutated, category in cases:
            with self.assertRaisesRegex(CodecError, '^' + category):
                parse_diff(bytes(mutated))
        n = 2
        length_offset = 8 + 8 * n + 64
        body_len = int.from_bytes(self.data[length_offset:length_offset + 4], 'little')
        header_end = length_offset + 4
        body_bad = bytearray(self.data)
        body_bad[header_end + 5] ^= 0x01
        with self.assertRaisesRegex(CodecError, '^diff-crc'):
            parse_diff(bytes(body_bad))
        crc_at = header_end + body_len
        crc_bad = bytearray(self.data)
        crc_bad[crc_at] ^= 0xff
        with self.assertRaisesRegex(CodecError, '^diff-crc'):
            parse_diff(bytes(crc_bad))
        digest_bad = bytearray(self.data)
        digest_bad[-1] ^= 0x01
        with self.assertRaisesRegex(CodecError, '^diff-sha256'):
            parse_diff(bytes(digest_bad))

    def test_oversize_artifact_rejected(self):
        with self.assertRaisesRegex(CodecError, '^diff-budget'):
            parse_diff(b'SKD1' + b'\0' * (DIFF_LIMIT + 16))

    def test_version_mismatch_and_direction(self):
        for direction, base in (('update', self.new_skt), ('undo', self.old_skt)):
            with self.subTest(direction=direction), \
                    self.assertRaisesRegex(CodecError, '^version-mismatch'):
                apply_diff(self.data, io.BytesIO(base), direction)
        with self.assertRaisesRegex(CodecError, '^direction'):
            apply_diff(self.data, io.BytesIO(self.old_skt), 'sideways')
        from skeletal_keyframe_tracks.diff import apply_diff_to_skr
        art = parse_diff(self.data)
        with self.assertRaisesRegex(CodecError, '^direction'):
            apply_diff_to_skr(art, io.BytesIO(self.old_skt), 'frobnicate')

    def test_skeleton_mismatch_at_generation(self):
        other_bones = [(1, 0xffffffff), (2, 1), (3, 1)]
        other_raw = oracle.raw_bytes(other_bones, [[], [], []])
        other_skt = skt_from_raw(other_raw)
        with self.assertRaisesRegex(CodecError, '^skeleton-mismatch'):
            make_diff(io.BytesIO(self.old_skt), io.BytesIO(other_skt))
        with self.assertRaisesRegex(CodecError, '^skeleton-mismatch'):
            make_diff(io.BytesIO(other_skt), io.BytesIO(self.new_skt))

    def test_corrupt_input_archive_rejected_before_diff(self):
        bad = bytearray(self.new_skt)
        bad[40] ^= 0xff
        with self.assertRaises(CodecError):
            make_diff(io.BytesIO(self.old_skt), io.BytesIO(bytes(bad)))
        with self.assertRaises(CodecError):
            make_diff(io.BytesIO(self.old_skt[:-10]), io.BytesIO(self.new_skt))

    def test_illegal_counts_rejected(self):
        art_bytes = serialize_artifact(
            ROOT_BONES, [(8193, 0, [])], b'\0' * 32, b'\0' * 32)
        with self.assertRaisesRegex(CodecError, '^diff-count'):
            parse_diff(art_bytes)
        art_bytes = serialize_artifact(
            ROOT_BONES, [(2, 2, [('keep', 5)])], b'\0' * 32, b'\0' * 32)
        with self.assertRaisesRegex(CodecError, '^diff-script'):
            parse_diff(art_bytes)

    def test_contradictory_change_after_reseal(self):
        # Single-frame track: old tick 0 -> new tick 5, mask 0 both sides.
        old_raw = oracle.raw_bytes([(1, 0xffffffff)], [[(0, None, None)]])
        new_raw = oracle.raw_bytes([(1, 0xffffffff)], [[(5, None, None)]])
        old_skt = skt_from_raw(old_raw)
        new_skt = skt_from_raw(new_raw)
        data = make_diff(io.BytesIO(old_skt), io.BytesIO(new_skt))
        # Edit wire begins at body offset 10 (section header); tick_old is the
        # first ULEB after TAG_EDIT and encodes tick 0 as a single 0x00 byte.
        joint_count = 1
        length_offset = 8 + 8 * joint_count + 64
        header_end = length_offset + 4
        tick_old_offset = header_end + 10 + 1  # absolute artifact offset

        def mutate(buf, _header_end, _body_len):
            self.assertEqual(buf[tick_old_offset], 0x00)
            buf[tick_old_offset] = 0x02  # zigzag 2 -> tick 1

        tampered = doracle.reseal(data, mutate_body=mutate)
        parse_diff(tampered)  # integrity and static structure still valid
        with self.assertRaisesRegex(CodecError, '^diff-conflict'):
            apply_diff(tampered, io.BytesIO(old_skt), 'update')

        def flip_old_hash(buf):
            buf[16] ^= 0xff  # old_sha starts right after the 8-byte skeleton

        hash_tampered = doracle.reseal(data, mutate_header=flip_old_hash)
        with self.assertRaisesRegex(CodecError, '^version-mismatch'):
            apply_diff(hash_tampered, io.BytesIO(old_skt), 'update')

    def test_apply_artifact_rejects_wrong_track_set(self):
        from skeletal_keyframe_tracks.diff import apply_artifact
        art = parse_diff(self.data)
        _bones, tracks = oracle.read_raw(RICH_OLD)
        with self.assertRaisesRegex(CodecError, '^skeleton-mismatch'):
            apply_artifact(art, tracks[:1], 'update')


class CliPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='skd-test-')
        self.dir = Path(self.temp.name)
        self.old_raw = oracle.raw_bytes(ROOT_BONES, [
            [(0, (1, 2, 3), (0, 0, 0, 32767)), (63, (2, 2, 2), None),
             (64, None, (1, 2, 3, 4))],
            [(9, None, None)]])
        self.new_raw = oracle.raw_bytes(ROOT_BONES, [
            [(0, (1, 2, 3), (0, 0, 0, 32767)), (64, (0, 0, 0), (1, 2, 3, 4)),
             (65, (9, 9, 9), None)],
            [(9, None, None)]])
        self.old_skt_path = self.dir / 'old.skt'
        self.new_skt_path = self.dir / 'new.skt'
        self.old_skt_bytes = skt_from_raw(self.old_raw)
        self.new_skt_bytes = skt_from_raw(self.new_raw)
        self.old_skt_path.write_bytes(self.old_skt_bytes)
        self.new_skt_path.write_bytes(self.new_skt_bytes)
        self.delta = self.dir / 'rev.skd'

    def tearDown(self):
        self.temp.cleanup()

    def run_cli(self, args, *, env=None, timeout=60):
        clean = {k: v for k, v in os.environ.items() if k != 'SKT_TEST_BARRIER'}
        if env:
            clean.update(env)
        return subprocess.run(CLI + args, cwd=str(ROOT), env=clean,
                              capture_output=True, timeout=timeout)

    def test_cli_diff_apply_verify_decode_extract(self):
        result = self.run_cli(['diff', str(self.old_skt_path), str(self.new_skt_path),
                               '-o', str(self.delta)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.delta.is_file())
        info = json.loads(result.stdout)
        self.assertEqual(info['scope'], 'diff')
        self.assertLessEqual(self.delta.stat().st_size, 3072)
        info_run = self.run_cli(['diff-info', str(self.delta)])
        self.assertEqual(info_run.returncode, 0, info_run.stderr)
        updated = self.dir / 'updated.skt'
        applied = self.run_cli(['apply-diff', str(self.delta), str(self.old_skt_path),
                                 '--direction', 'update', '-o', str(updated)])
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertEqual(json.loads(applied.stdout)['direction'], 'update')
        verify = self.run_cli(['verify', str(updated)])
        self.assertEqual(verify.returncode, 0, verify.stderr)
        decoded = self.dir / 'updated.skr'
        dec = self.run_cli(['decode', str(updated), '-o', str(decoded)])
        self.assertEqual(dec.returncode, 0, dec.stderr)
        self.assertEqual(decoded.read_bytes(), self.new_raw)
        # Positional direction + undo from the published updated archive.
        restored = self.dir / 'restored.skt'
        undone = self.run_cli(['apply-diff', str(self.delta), str(updated),
                               'undo', '-o', str(restored)])
        self.assertEqual(undone.returncode, 0, undone.stderr)
        verify2 = self.run_cli(['verify', str(restored)])
        self.assertEqual(verify2.returncode, 0, verify2.stderr)
        restored_skr = self.dir / 'restored.skr'
        dec2 = self.run_cli(['decode', str(restored), '-o', str(restored_skr)])
        self.assertEqual(dec2.returncode, 0, dec2.stderr)
        self.assertEqual(restored_skr.read_bytes(), self.old_raw)
        extracted = self.dir / 'slice.skr'
        ext = self.run_cli(['extract', str(updated), '--joint', '1',
                            '--start', '0', '--end', '70', '-o', str(extracted)])
        self.assertEqual(ext.returncode, 0, ext.stderr)
        expected_slice = oracle.interval(self.new_raw, 1, 0, 70)
        self.assertEqual(extracted.read_bytes(), expected_slice)

    def test_output_aliases_and_failed_apply_preserve_target(self):
        result = self.run_cli(['diff', str(self.old_skt_path), str(self.new_skt_path),
                               '-o', str(self.delta)])
        self.assertEqual(result.returncode, 0, result.stderr)
        sentinel = b'previous target bytes \x00\xff'
        # Output equals the old input path itself.
        same = self.dir / 'old.skt'
        same.write_bytes(self.old_skt_bytes)
        r1 = self.run_cli(['diff', str(self.old_skt_path), str(self.new_skt_path),
                           '-o', str(same)])
        self.assertNotEqual(r1.returncode, 0)
        self.assertIn(b'same-file', r1.stderr)
        self.assertEqual(same.read_bytes(), self.old_skt_bytes)
        # Hard-link alias of an input used as the output target.
        link = self.dir / 'old-hardlink.skt'
        os.link(self.old_skt_path, link)
        r2 = self.run_cli(['diff', str(self.old_skt_path), str(self.new_skt_path),
                           '-o', str(link)])
        self.assertNotEqual(r2.returncode, 0)
        self.assertIn(b'same-file', r2.stderr)
        self.assertEqual(link.read_bytes(), self.old_skt_bytes)
        # Symlink alias of an input as the output target.
        sym = self.dir / 'old-symlink.skt'
        sym.symlink_to(self.old_skt_path)
        r3 = self.run_cli(['apply-diff', str(self.delta), str(self.old_skt_path),
                          'update', '-o', str(sym)])
        self.assertNotEqual(r3.returncode, 0)
        self.assertTrue(os.path.islink(sym))
        # Apply output aliases the diff artifact and the base respectively.
        r4 = self.run_cli(['apply-diff', str(self.delta), str(self.old_skt_path),
                          'update', '-o', str(self.delta)])
        self.assertNotEqual(r4.returncode, 0)
        self.assertIn(b'same-file', r4.stderr)
        r5 = self.run_cli(['apply-diff', str(self.delta), str(self.old_skt_path),
                          'update', '-o', str(self.old_skt_path)])
        self.assertNotEqual(r5.returncode, 0)
        self.assertIn(b'same-file', r5.stderr)
        self.assertEqual(self.old_skt_path.read_bytes(), self.old_skt_bytes)
        # Corrupt diff: existing output target stays byte-identical.
        corrupt = self.dir / 'corrupt.skd'
        corrupt.write_bytes(self.delta.read_bytes()[:-20])
        target = self.dir / 'out.skt'
        target.write_bytes(sentinel)
        r6 = self.run_cli(['apply-diff', str(corrupt), str(self.old_skt_path),
                           'update', '-o', str(target)])
        self.assertNotEqual(r6.returncode, 0)
        self.assertEqual(target.read_bytes(), sentinel)
        self.assertFalse(list(self.dir.glob('.skt-*.tmp')))

    def test_python_path_api_publication_and_alias_refusal(self):
        from skeletal_keyframe_tracks import apply_diff, make_diff
        delta = self.dir / 'api.rev.skd'
        report = make_diff(str(self.old_skt_path), str(self.new_skt_path),
                           str(delta))
        self.assertEqual(report['bytes'], delta.stat().st_size)
        updated = self.dir / 'api-updated.skt'
        applied = apply_diff(str(delta), str(self.old_skt_path), 'update',
                             str(updated))
        self.assertEqual(applied['direction'], 'update')
        self.assertEqual(skr_from_skt(updated.read_bytes()), self.new_raw)
        restored = self.dir / 'api-restored.skt'
        undone = apply_diff(str(delta), str(updated), 'undo', str(restored))
        self.assertEqual(undone['direction'], 'undo')
        self.assertEqual(skr_from_skt(restored.read_bytes()), self.old_raw)
        # Path API must enforce the same output/input identity refusal.
        with self.assertRaisesRegex(CodecError, '^same-file'):
            apply_diff(str(delta), str(self.old_skt_path), 'update', str(delta))
        self.assertEqual(delta.read_bytes()[:4], b'SKD1')
        # Bytes-in / bytes-out convenience still works.
        data = make_diff(io.BytesIO(self.old_skt_bytes),
                         io.BytesIO(self.new_skt_bytes))
        skt = apply_diff(data, io.BytesIO(self.old_skt_bytes), 'update')
        self.assertEqual(skr_from_skt(skt), self.new_raw)

    def test_generation_deterministic_in_independent_processes(self):
        d1 = self.dir / 'd1'
        d2 = self.dir / 'd2'
        d1.mkdir()
        d2.mkdir()
        for d in (d1, d2):
            (d / 'old.skt').write_bytes(self.old_skt_bytes)
            (d / 'new.skt').write_bytes(self.new_skt_bytes)
        r1 = self.run_cli(['diff', str(d1 / 'old.skt'), str(d1 / 'new.skt'),
                           '-o', str(d1 / 'rev.skd')])
        r2 = self.run_cli(['diff', str(d2 / 'old.skt'), str(d2 / 'new.skt'),
                           '-o', str(d2 / 'rev.skd')])
        self.assertEqual((r1.returncode, r2.returncode), (0, 0),
                         (r1.stderr, r2.stderr))
        self.assertEqual((d1 / 'rev.skd').read_bytes(),
                         (d2 / 'rev.skd').read_bytes())

    def _barrier_run(self, args):
        notify_r, notify_w = os.pipe()
        release_r, release_w = os.pipe()
        env = {k: v for k, v in os.environ.items() if k != 'SKT_TEST_BARRIER'}
        env['SKT_TEST_BARRIER'] = f'{notify_w},{release_r}'
        proc = subprocess.Popen(CLI + args, cwd=str(ROOT), env=env,
                                pass_fds=(notify_w, release_r),
                                start_new_session=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return proc, notify_r, notify_w, release_r, release_w

    def _wait_barrier(self, notify_r, proc):
        ready, _, _ = select.select([notify_r], [], [], 20)
        self.assertTrue(ready, 'barrier not reached')
        self.assertEqual(os.read(notify_r, 1), b'!')
        self.assertIsNone(proc.poll())

    def test_diff_writer_kill_recovery_and_contention(self):
        delta = self.dir / 'kill-rev.skd'
        delta.write_bytes(b'generation sentinel\x00')
        args = ['diff', str(self.old_skt_path), str(self.new_skt_path), '-o', str(delta)]
        proc, nr, nw, rr, rw = self._barrier_run(args)
        try:
            self._wait_barrier(nr, proc)
            contender = self.run_cli(args)
            self.assertNotEqual(contender.returncode, 0)
            self.assertIn(b'target-busy', contender.stderr)
            self.assertEqual(delta.read_bytes(), b'generation sentinel\x00')
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
            proc.communicate(timeout=5)
        finally:
            for fd in (nr, nw, rr, rw):
                os.close(fd)
        self.assertEqual(delta.read_bytes(), b'generation sentinel\x00')
        self.assertTrue(list(self.dir.glob('.skt-*.tmp')))
        rerun = self.run_cli(args, timeout=60)
        self.assertEqual(rerun.returncode, 0, rerun.stderr)
        self.assertTrue(delta.read_bytes()[:4] == b'SKD1')
        self.assertFalse(list(self.dir.glob('.skt-*.tmp')))
        updated = self.dir / 'kill-updated.skt'
        applied = self.run_cli(['apply-diff', str(delta), str(self.old_skt_path),
                                'update', '-o', str(updated)])
        self.assertEqual(applied.returncode, 0, applied.stderr)
        decoded = self.dir / 'kill-updated.skr'
        dec = self.run_cli(['decode', str(updated), '-o', str(decoded)])
        self.assertEqual(dec.returncode, 0, dec.stderr)
        self.assertEqual(decoded.read_bytes(), self.new_raw)

    def test_apply_writer_kill_recovery_keeps_old_target(self):
        delta = self.dir / 'apply-rev.skd'
        made = self.run_cli(['diff', str(self.old_skt_path), str(self.new_skt_path),
                             '-o', str(delta)])
        self.assertEqual(made.returncode, 0, made.stderr)
        out = self.dir / 'kill-out.skt'
        sentinel = b'apply target sentinel\xff\x00' * 4
        out.write_bytes(sentinel)
        args = ['apply-diff', str(delta), str(self.old_skt_path), '--direction',
                'update', '-o', str(out)]
        proc, nr, nw, rr, rw = self._barrier_run(args)
        try:
            self._wait_barrier(nr, proc)
            contender = self.run_cli(args)
            self.assertNotEqual(contender.returncode, 0)
            self.assertIn(b'target-busy', contender.stderr)
            self.assertEqual(out.read_bytes(), sentinel)
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=10)
            proc.communicate(timeout=5)
        finally:
            for fd in (nr, nw, rr, rw):
                os.close(fd)
        self.assertEqual(out.read_bytes(), sentinel)
        self.assertTrue(list(self.dir.glob('.skt-*.tmp')))
        rerun = self.run_cli(args, timeout=60)
        self.assertEqual(rerun.returncode, 0, rerun.stderr)
        self.assertFalse(list(self.dir.glob('.skt-*.tmp')))
        decoded = self.dir / 'kill-out.skr'
        dec = self.run_cli(['decode', str(out), '-o', str(decoded)])
        self.assertEqual(dec.returncode, 0, dec.stderr)
        self.assertEqual(decoded.read_bytes(), self.new_raw)
        # The recovered diff still undoes the published update.
        restored = self.dir / 'kill-restored.skt'
        undo = self.run_cli(['apply-diff', str(delta), str(out), 'undo',
                              '-o', str(restored)])
        self.assertEqual(undo.returncode, 0, undo.stderr)
        restored_skr = self.dir / 'kill-restored.skr'
        dec2 = self.run_cli(['decode', str(restored), '-o', str(restored_skr)])
        self.assertEqual(dec2.returncode, 0, dec2.stderr)
        self.assertEqual(restored_skr.read_bytes(), self.old_raw)


class IoBoundsTests(unittest.TestCase):
    def test_request_sizes_never_exceed_64kib(self):
        from skeletal_keyframe_tracks.diff import build_diff

        class CountingReader(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.max_read = 0

            def read(self, n=-1):
                if isinstance(n, int) and n > 0:
                    self.max_read = max(self.max_read, n)
                return super().read(n)

        old_skt = skt_from_raw(RICH_OLD)
        new_skt = skt_from_raw(RICH_NEW)
        old_r, new_r = CountingReader(old_skt), CountingReader(new_skt)
        data, _report = build_diff(old_r, new_r)
        self.assertLessEqual(old_r.max_read, 64 << 10)
        self.assertLessEqual(new_r.max_read, 64 << 10)

        class CountingWriter(io.BytesIO):
            def __init__(self):
                super().__init__()
                self.max_write = 0

            def write(self, payload):
                self.max_write = max(self.max_write, len(payload))
                return super().write(payload)

        sink = CountingWriter()
        make_diff(io.BytesIO(old_skt), io.BytesIO(new_skt), sink)
        self.assertLessEqual(sink.max_write, 64 << 10)
        skt_out = CountingWriter()
        apply_diff(data, io.BytesIO(old_skt), 'update', skt_out)
        self.assertLessEqual(skt_out.max_write, 64 << 10)


if __name__ == '__main__':
    unittest.main(verbosity=2)
