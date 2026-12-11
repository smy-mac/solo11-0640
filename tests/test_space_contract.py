"""Contract tests for the bounded-staging verify/decode redesign.

The full process-isolated space measurement with the seed-510673 ceilings
lives in ``tools/space_regression.py``; these tests keep the same invariants
fast inside ``unittest discover`` and pin the frozen error vectors under
chunked feeding, synchronous events and failure-reset reuse.
"""
import io
import os
import sys
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import seed_fixtures as sf  # noqa: E402
from skeletal_keyframe_tracks import Session, transfer  # noqa: E402
from skeletal_keyframe_tracks.codec import BlockStore, HEAD  # noqa: E402


def drive(data, entry='verify', chunk_caps=None):
    """Drive a Session with a capped non-addressable reader; return facts."""
    sink = io.BytesIO() if entry == 'decode' else None
    events = []
    session = Session('decode', sink, lambda event, _p: events.append(event))
    store = session.spool
    reader = sf.CappedReader(data, caps=chunk_caps if chunk_caps is not None else sf.READ_CAPS)
    result = error = None
    try:
        while True:
            chunk = reader.read(64 << 10)
            if not chunk:
                result = session.finish()
                break
            session.feed(chunk)
    except Exception as exc:  # CodecError carries the frozen tuple
        error = (getattr(exc, 'category', type(exc).__name__), getattr(exc, 'offset', None))
    finally:
        session.close()
    return dict(result=result, error=error, events=events,
                output=sink.getvalue() if sink is not None else b'',
                peak_file=store.peak_file, peak_mem=store.peak_mem,
                mem_limit=store.mem_limit, max_request=reader.max_request)


class SpaceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = sf.build_case_set(transfer)

    def test_reference_fixtures_match_independent_oracle(self):
        for case in self.cases:
            self.assertEqual(len(case['raw']), sf.REFERENCE_RAW_SIZES[case['variant']])
            self.assertEqual(len(case['skt']), sf.REFERENCE_SKT_SIZES[case['variant']])
            self.assertEqual(case['bad_error'], ('wire-sha256', len(case['skt']) - 32))
            self.assertEqual(case['trailing_error'], ('trailing-data', len(case['skt'])))

    def test_space_ceilings_and_content_for_all_samples(self):
        for case in self.cases:
            v = case['variant']
            for kind, data, expected_error in (
                    ('good', case['skt'], None),
                    ('bad', case['bad'], case['bad_error'])):
                for entry in ('verify', 'decode'):
                    with self.subTest(v=v, kind=kind, entry=entry):
                        run = drive(data, entry)
                        self.assertLessEqual(run['peak_file'], sf.STAGING_LIMITS[v],
                                             'private staging file peak over ceiling')
                        self.assertLessEqual(run['peak_mem'], sf.RESTORE_MEM_CEILING)
                        self.assertLessEqual(run['max_request'], 64 << 10)
                        self.assertEqual(run['events'],
                                         ['skeleton'] + ['block'] * sf.TOTAL_BLOCK_EVENTS)
                        if expected_error is None:
                            self.assertIsNone(run['error'])
                            self.assertEqual(run['result']['joints'], 32)
                            self.assertEqual(run['result']['frames'], 4632)
                            self.assertEqual(run['result']['raw_sha256'], case['raw_sha256'])
                            if entry == 'decode':
                                self.assertEqual(run['output'], case['raw'])
                        else:
                            self.assertEqual(run['error'], expected_error)
                            self.assertEqual(run['output'], b'')

    def test_chunk_splits_preserve_first_error_vectors(self):
        # Byte-at-a-time and several fixed splits for the summary errors that
        # only surface after every block event has been delivered.
        for case in self.cases:
            for data, expected in ((case['bad'], case['bad_error']),
                                 (case['trailing'], case['trailing_error'])):
                for chunk in (1, 2, 17, 257, 4093):
                    run = drive(data, chunk_caps=(chunk,))
                    self.assertEqual(run['error'], expected,
                                     msg=f"v{case['variant']} chunk={chunk}")
                    self.assertEqual(run['output'], b'')
                    self.assertEqual(len(run['events']), sf.TOTAL_BLOCK_EVENTS + 1)

    def test_reset_after_failure_decodes_new_input(self):
        bad0 = self.cases[0]
        good2 = self.cases[2]
        sink = io.BytesIO()
        events = []
        session = Session('decode', sink, lambda event, _p: events.append(event))
        reader = sf.CappedReader(bad0['bad'])
        with self.assertRaises(Exception) as caught:
            while True:
                chunk = reader.read(64 << 10)
                if not chunk:
                    session.finish()
                    break
                session.feed(chunk)
        self.assertEqual((caught.exception.category, caught.exception.offset),
                         bad0['bad_error'])
        session.close()

        sink2 = io.BytesIO()
        events2 = []
        session.reset(sink2, lambda event, _p: events2.append(event))
        reader2 = sf.CappedReader(good2['skt'])
        while True:
            chunk = reader2.read(64 << 10)
            if not chunk:
                result = session.finish()
                break
            session.feed(chunk)
        self.assertEqual(result['raw_sha256'], good2['raw_sha256'])
        self.assertEqual(sink2.getvalue(), good2['raw'])
        self.assertEqual(events2, ['skeleton'] + ['block'] * sf.TOTAL_BLOCK_EVENTS)
        session.close()

    def test_block_store_bounded_and_order_preserving(self):
        store = BlockStore(mem_limit=256)
        records = []
        for i in range(30):
            length = (i * 37) % 100
            record = HEAD.pack(b'B', i % 32, i % 64, 1 + i % 64, length) \
                + bytes((i + j) & 0xff for j in range(length)) + b'\x00\x00\x00\x00'
            records.append(record)
            store.append(record)
            self.assertLessEqual(len(store.mem), 256)
        self.assertEqual(b''.join(store.records()), b''.join(records))
        self.assertLessEqual(store.peak_mem, 256)
        store.close()
        self.assertEqual(store.mem, bytearray())


if __name__ == '__main__':
    unittest.main(verbosity=2)
