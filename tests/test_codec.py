import io
import os
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
from struct import pack, pack_into, unpack_from
from tempfile import TemporaryDirectory
import unittest
from zlib import crc32

from oracle import interval, raw_bytes, read_pack, read_raw
from skeletal_keyframe_tracks import CodecError, Session, extract, transfer

ROOT = 0xffffffff
GOLD = bytes.fromhex(Path(__file__).with_name('golden.hex').read_text())
BONES = [(1, ROOT), (2, 1)]
RAW = raw_bytes(BONES, [[(-2, None, None), (9, None, None)], [(3, None, None), (9, None, None)]])


def converted(mode, data):
    result = io.BytesIO()
    transfer(mode, io.BytesIO(data), result)
    return result.getvalue()


def reseal(data, meta_end):
    data = bytearray(data)
    directory, = unpack_from('<Q', data, len(data)-76)
    data[-64:-32] = sha256(data[:meta_end]+data[directory:-64]).digest()
    data[-32:] = sha256(data[:-32]).digest()
    return bytes(data)


def mutate_block(relative, value):
    data = bytearray(GOLD)
    offset = 38
    data[offset+relative] = value
    pack_into('<I', data, offset+23, crc32(data[offset:offset+23]))
    return reseal(data, offset)


def with_extension(ext):
    data = bytearray(GOLD[:38] + ext + GOLD[38:])
    pack_into('<H', data, 10, len(ext))
    directory, = unpack_from('<Q', GOLD, len(GOLD)-76)
    directory += len(ext)
    pack_into('<Q', data, len(data)-76, directory)
    for entry in (directory+7, directory+43):
        original, = unpack_from('<Q', data, entry)
        pack_into('<Q', data, entry, original+len(ext))
    return reseal(data, 38+len(ext))


class CodecTests(unittest.TestCase):
    def test_golden(self):
        self.assertEqual(read_pack(GOLD), RAW)
        self.assertEqual(converted('encode', RAW), GOLD)
        self.assertEqual(converted('decode', GOLD), RAW)
        self.assertEqual(GOLD[28:38].hex(), 'feffffffffffffff0506')
        self.assertEqual((GOLD[53:55], GOLD[80:82]), (b'\0\2', b'\1\1'))
        self.assertEqual(converted('decode', with_extension(b'\2\3\0\1\0\0')), RAW)

    def test_edge_tracks_and_extremes(self):
        lo, hi = -(1 << 63), (1 << 63)-1
        frames = [(lo, (-(1 << 31), 0, 0), (-32768, 0, 0, 32767)),
                  (-1, ((1 << 31)-1, 0, 0), (32767, 0, 0, -32768)),
                  (0, None, None), (hi, (0, 0, 0), (0, 0, 0, 32767))]
        for bones, tracks in [([], []), ([(1, 3), (2, ROOT), (3, ROOT)], [frames, [], [(hi, None, None)]]),
                              (BONES, [[(lo, None, None)], [(hi, None, None)]])]:
            raw = raw_bytes(bones, tracks)
            encoded = converted('encode', raw)
            self.assertEqual(read_pack(encoded), raw)
            self.assertEqual(converted('decode', encoded), raw)
            for joint, _ in bones:
                for start, end in [(lo, hi+1), (hi, hi+1), (hi+1, hi+1), (0, 0), (-2, 0)]:
                    result = io.BytesIO()
                    extract(io.BytesIO(encoded), joint, start, end, result)
                    self.assertEqual(result.getvalue(), interval(raw, joint, start, end))

    def test_corruption(self):
        directory, = unpack_from('<Q', GOLD, len(GOLD)-76)
        overlap = bytearray(GOLD)
        pack_into('<Q', overlap, directory+43, 38)
        bad_count = bytearray(GOLD)
        pack_into('<I', bad_count, directory+1, 3)
        bad_sha = bytearray(GOLD)
        bad_sha[-1] ^= 1
        bad_crc = bytearray(GOLD)
        bad_crc[61] ^= 1
        deep = b'\1\0\0'
        for _ in range(4):
            deep = b'\2' + pack('<H', len(deep)) + deep
        cases = [(b'FAIL'+GOLD[4:], 'magic'), (GOLD+b'x', 'trailing-data'),
                 (bad_crc, 'block-crc'), (bad_sha, 'wire-sha256'),
                 (mutate_block(15, 3), 'integer-range'), (mutate_block(22, 3), 'integer-range'),
                 (mutate_block(19, 128), 'presence-padding'),
                 (reseal(overlap, 38), 'directory-offset'), (reseal(bad_count, 38), 'directory-count'),
                 (with_extension(b'\2\3\0\1\1\0\1\0\0'), 'extension-length'),
                 (with_extension(deep), 'extension-nesting')]
        for data, category in cases:
            with self.subTest(category=category), self.assertRaisesRegex(CodecError, '^'+category):
                converted('decode', data)
        for cut in range(len(GOLD)):
            with self.subTest(cut=cut), self.assertRaisesRegex(CodecError, f'^truncated at byte {cut}$'):
                converted('decode', GOLD[:cut])
        for bones, frames, category in [([(1, 2), (2, 1)], [], 'parent-cycle'),
                                         ([(1, ROOT), (1, ROOT)], [], 'joint-id'),
                                         ([(1, 3), (2, ROOT)], [], 'parent-id'),
                                         (BONES, [(2, None, None), (1, None, None)], 'tick-gap')]:
            with self.assertRaisesRegex(CodecError, '^'+category):
                converted('encode', raw_bytes(bones, [frames, []]))

    def test_sessions_and_short_io(self):
        class ShortWriter(io.BytesIO):
            def write(self, data):
                return super().write(data[:2])

        class ShortReader(io.BytesIO):
            def read(self, count):
                return super().read(min(1, count))

        writers = [ShortWriter(), ShortWriter()]
        events = []
        a = Session('decode', writers[0], lambda *event: events.append(event))
        b = Session('encode', writers[1])
        for i in range(len(GOLD)):
            a.feed(GOLD[i:i+1]); b.feed(RAW[i:i+1])
        self.assertEqual([name for name, _ in events], ['skeleton', 'block', 'block'])
        self.assertEqual(a.finish(), b.finish())
        self.assertEqual([item.getvalue() for item in writers], [RAW, GOLD])
        a.reset()
        a.feed(GOLD[:5])
        with self.assertRaisesRegex(CodecError, 'truncated at byte 5'):
            a.finish()
        with self.assertRaisesRegex(CodecError, 'session-terminal'):
            a.feed(GOLD)
        a.reset(receiver=lambda *_: a.feed(b''))
        with self.assertRaisesRegex(CodecError, 'callback|reentry'):
            a.feed(GOLD)
        a.reset()
        a.feed(GOLD)
        a.finish()
        writer = ShortWriter()
        transfer('decode', ShortReader(GOLD), writer)
        self.assertEqual(writer.getvalue(), RAW)

        class Stalled:
            def write(self, data):
                return 0

        b.reset(Stalled())
        b.feed(RAW)
        with self.assertRaisesRegex(CodecError, 'write-progress'):
            b.finish()
        with self.assertRaisesRegex(CodecError, 'session-terminal'):
            b.finish()

    def test_budget_fields_and_final_acceptance(self):
        header_cases = [('encode', b'SKR1'+pack('<H', 257), 'joint-count', 4),
                        ('encode', RAW[:22]+pack('<I', 8193), 'frame-count', 22),
                        ('decode', b'SKT1'+pack('<HIH', 0, 65537, 0), 'dictionary-count', 6),
                        ('decode', b'SKT1'+pack('<HIH', 0, 0, 1025), 'extension-budget', 10),
                        ('decode', GOLD[:47]+pack('<I', 4097), 'block-length', 47)]
        for mode, data, category, offset in header_cases:
            with self.subTest(category=category), self.assertRaisesRegex(CodecError, f'{category} at byte {offset}'):
                converted(mode, data)
        chain = [(i, i+1) for i in range(33)] + [(33, ROOT)]
        with self.assertRaisesRegex(CodecError, 'parent-depth'):
            converted('encode', raw_bytes(chain, [[] for _ in chain]))
        events = []
        writer = io.BytesIO()
        session = Session('decode', writer, lambda event, _: events.append(event))
        session.feed(GOLD[:-1])
        self.assertEqual(events, ['skeleton', 'block', 'block'])
        self.assertEqual(writer.getvalue(), b'')
        with self.assertRaisesRegex(CodecError, 'truncated'):
            session.finish()
        with self.assertRaisesRegex(CodecError, 'session-terminal'):
            session.feed(GOLD[-1:])
        session.reset(writer)
        session.feed(GOLD)
        session.finish()
        self.assertEqual(writer.getvalue(), RAW)

    def test_local_read_set(self):
        class Reader(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.reads = []

            def read(self, n):
                start = self.tell()
                data = super().read(min(7, n))
                self.reads.append((start, self.tell()))
                return data

        frames = [(i, (0, 0, 0) if i % 7 == 0 else None, None) for i in range(193)]
        raw = raw_bytes(BONES, [frames, frames])
        data = bytearray(converted('encode', raw))
        directory, = unpack_from('<Q', data, len(data)-76)
        blocks = [unpack_from('<QI', data, directory+offset) for offset in
                  (7, 37, 67, 97, 133, 163, 193, 223)]
        data[blocks[2][0]+13] ^= 1
        with self.assertRaisesRegex(CodecError, 'block-crc'):
            converted('decode', data)
        reader = Reader(data)
        result = io.BytesIO()
        status = extract(reader, 1, 63, 65, result)
        self.assertEqual((status['scope'], status['blocks']), ('local', 2))
        self.assertEqual(result.getvalue(), interval(raw, 1, 63, 65))
        for i, (offset, span) in enumerate(blocks):
            self.assertEqual(any(a < offset+span and b > offset for a, b in reader.reads), i < 2)
        for lo, hi, category in [(1, 0, 'query-range'), (0, 1, 'unknown-joint')]:
            with self.assertRaisesRegex(CodecError, category):
                extract(io.BytesIO(data), 100, lo, hi)

    def test_cli_stdin_and_refusals(self):
        cli = [sys.executable or '/proc/self/exe', '-B', '-m', 'skeletal_keyframe_tracks']
        with TemporaryDirectory() as directory:
            path = Path(directory)
            pack_file = path/'pack'
            process = subprocess.Popen(cli+['encode', '-', '-o', str(pack_file)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       bufsize=0)
            with process:
                try:
                    for i in range(0, len(RAW), 3):
                        os.write(process.stdin.fileno(), RAW[i:i+3])
                    out, err = process.communicate(timeout=10)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.communicate(timeout=5)
            self.assertEqual(process.returncode, 0, (out, err))
            self.assertEqual(pack_file.read_bytes(), GOLD)
            subdir = path/'subdir'
            subdir.mkdir()
            for destination in (pack_file, path/'link', subdir):
                if destination.name == 'link':
                    destination.symlink_to(pack_file)
                result = subprocess.run(cli+['decode', str(pack_file), '-o', str(destination)],
                                        capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)
            self.assertEqual(pack_file.read_bytes(), GOLD)
            verify = subprocess.run(cli+['verify', '-'], input=GOLD, capture_output=True, timeout=10)
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertEqual(read_raw(RAW)[0], BONES)
            old = path/'old'
            old.write_bytes(b'old')
            failed = subprocess.run(cli+['decode', '-', '-o', str(old)], input=GOLD[:-1],
                                    capture_output=True, timeout=10)
            self.assertEqual(failed.returncode, 1)
            self.assertIn(b'truncated', failed.stderr)
            self.assertEqual(old.read_bytes(), b'old')
