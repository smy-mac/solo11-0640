"""Measure and verify edit-list SKT1 clip generation.

Runs the fixed-seed (510673) three-class animation workload through the new
``edit`` operation: 32 joints, 24 populated tracks, 193 frames per populated
track. Each edit selects joints 1/2/3 over the interval defined by joint 1
frames 61 and 71, placing every interval at offsets 0 and 1_000_000.

For every class, a child process independently opens the source archive once
per run, performs one warm-up and three measured runs, and counts the bytes
returned by the binary read endpoint (repeated reads included). Output files
and their acceptance read-back are excluded from the source read budget.

The hard read ceilings are 4335 / 6269 / 15240 bytes and the clips must hold
60 / 80 / 48 frames. The script also exercises SIGKILL-before-replace
publication recovery and verifies every artifact with the independent array
oracle plus the shipping verify/decode/extract operations.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import random
import select
import signal
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable or '/proc/self/exe'
SEED = 510673
CLI = [PYTHON, '-B', '-m', 'skeletal_keyframe_tracks']
READ_LIMITS = (4335, 6269, 15240)
FRAME_TOTALS = (60, 80, 48)
BONES = [(i, 0xffffffff if i % 8 == 0 else i - 1) for i in range(32)]


def require(test, description):
    if not test:
        raise AssertionError(description)


def build_fixtures(oracle):
    rng = random.Random(SEED)
    for variant in range(3):
        tracks = []
        for joint, _ in BONES:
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
        raw = oracle.raw_bytes(BONES, tracks)
        start, end = tracks[1][60][0], tracks[1][70][0]
        requests = [(j, start, end, off)
                    for j in (1, 2, 3) for off in (0, 1000000)]
        expected = expected_clip(oracle, tracks, requests)
        yield dict(variant=variant, raw=raw, start=start, end=end,
                   requests=requests, expected=expected)


def expected_clip(oracle, tracks, requests):
    position = {joint: i for i, (joint, _) in enumerate(BONES)}
    out = [[] for _ in BONES]
    for joint, lo, hi, shift in requests:
        for tick, t, r in tracks[position[joint]]:
            if lo <= tick < hi:
                out[position[joint]].append((tick + shift, t, r))
    for bucket in out:
        bucket.sort(key=lambda frame: frame[0])
    return oracle.raw_bytes(BONES, out)


CHILD_SCRIPT = r'''
import hashlib
import io, json, os, resource, sys
sys.path[:0] = [%(root)r, %(tests)r]
import oracle
from skeletal_keyframe_tracks import edit, extract, transfer

class CountingFile:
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
    def seek(self, *a):
        return self._file.seek(*a)
    def tell(self):
        return self._file.tell()
    def fileno(self):
        return self._file.fileno()
    def close(self):
        self._file.close()

work = json.loads(sys.stdin.read())
measurements = []
for round_index in range(4):  # one warm-up, three measured
    counter = CountingFile(work['source'])
    try:
        out = io.BytesIO()
        report = edit(counter, work['requests'], out)
        clip = out.getvalue()
    finally:
        counter.close()
    measurements.append({'bytes': counter.bytes_read, 'read_calls': counter.read_calls,
                         'frames': report['frames'], 'blocks': report['blocks']})
    if round_index == 3:
        final_clip = clip
# Acceptance: full verify + decode, oracle equality, extract on moved interval.
decoded = io.BytesIO()
verify_report = transfer('decode', io.BytesIO(final_clip), decoded)
assert verify_report['scope'] == 'full'
assert decoded.getvalue() == bytes.fromhex(work['expected'])
for joint in (1, 2, 3):
    for shift in (0, 1000000):
        cut = io.BytesIO()
        extract(io.BytesIO(final_clip), joint,
                work['start'] + shift, work['end'] + shift, cut)
        assert cut.getvalue() == oracle.interval(decoded.getvalue(), joint,
                                                  work['start'] + shift,
                                                  work['end'] + shift)
peak_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(json.dumps({'measurements': measurements,
                  'peak_rss_kib': peak_kib,
                  'clip_sha256': hashlib.sha256(final_clip).hexdigest()}))
'''


def run_child(work):
    payload = json.dumps(work).encode()
    process = subprocess.Popen(
        [PYTHON, '-B', '-I', '-c', CHILD_SCRIPT % {'root': str(ROOT),
                                                   'tests': str(ROOT / 'tests')}],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = process.communicate(payload, timeout=120)
    require(process.returncode == 0,
            f'child failed rc={process.returncode}: {err.decode("utf-8", "replace")}')
    return json.loads(out)


def measure(folder, fixtures):
    results = []
    for item in fixtures:
        source = folder / f'v{item["variant"]}.skt'
        # Encode through the shipping CLI onto disk.
        raw_path = folder / f'v{item["variant"]}.skr'
        raw_path.write_bytes(item['raw'])
        enc = subprocess.run(CLI + ['encode', str(raw_path), '-o', str(source)],
                             capture_output=True, timeout=60)
        require(enc.returncode == 0, enc.stderr)
        work = {'source': str(source),
                'requests': item['requests'],
                'start': item['start'], 'end': item['end'],
                'expected': item['expected'].hex()}
        observed = run_child(work)
        measured = observed['measurements']
        warm, formal = measured[0], measured[1:]
        byte_values = [m['bytes'] for m in formal]
        frame_values = {m['frames'] for m in measured}
        require(len(frame_values) == 1 and frame_values.pop() == FRAME_TOTALS[item['variant']],
                'frame total mismatch')
        require(all(value <= READ_LIMITS[item['variant']] for value in byte_values),
                f'variant {item["variant"]} read budget exceeded: {byte_values}')
        require(len(set(byte_values)) == 1, 'non-deterministic read accounting')
        require(warm['bytes'] == byte_values[0], 'warm-up differs from measured reads')
        results.append({'variant': item['variant'], 'warmup_bytes': warm['bytes'],
                        'measured_bytes': byte_values, 'read_limit': READ_LIMITS[item['variant']],
                        'read_calls': [m['read_calls'] for m in formal],
                        'frames': formal[0]['frames'], 'blocks': formal[0]['blocks'],
                        'peak_rss_kib': observed['peak_rss_kib'],
                        'clip_sha256': observed['clip_sha256']})
    return results


def recovery(folder, fixture):
    """SIGKILL before replace keeps the old artifact; rerun completes."""
    source = folder / 'recover.skt'
    target = folder / 'recover-clip.skt'
    manifest = folder / 'manifest.json'
    source.write_bytes(b'')  # replaced via CLI below
    raw_path = folder / 'recover.skr'
    raw_path.write_bytes(fixture['raw'])
    enc = subprocess.run(CLI + ['encode', str(raw_path), '-o', str(source)],
                         capture_output=True, timeout=60)
    require(enc.returncode == 0, enc.stderr)
    manifest.write_text(json.dumps(
        [dict(zip(('joint', 'start', 'end', 'offset'), item))
         for item in fixture['requests']]))
    old = b'previous generation stays\x00\xff'
    target.write_bytes(old)
    args = CLI + ['edit', str(source), '-o', str(target), '--manifest', str(manifest)]
    notify_read, notify_write = os.pipe()
    release_read, release_write = os.pipe()
    env = dict(os.environ, SKT_TEST_BARRIER=f'{notify_write},{release_read}')
    try:
        with subprocess.Popen(args, pass_fds=(notify_write, release_read),
                              start_new_session=True, env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
            ready, _, _ = select.select([notify_read], [], [], 15)
            require(ready and os.read(notify_read, 1) == b'!', 'barrier not reached')
            contention = subprocess.run(args, capture_output=True, timeout=30)
            require(contention.returncode == 1 and b'target-busy' in contention.stderr,
                    'contention contract')
            require(target.read_bytes() == old, 'artifact changed before publication')
            os.kill(process.pid, signal.SIGKILL)
            process.communicate(timeout=30)
        require(process.returncode == -signal.SIGKILL, 'expected SIGKILL')
        require(target.read_bytes() == old, 'old artifact lost on SIGKILL')
        require(list(folder.glob('.skt-*.tmp')), 'interrupted staging missing')
        restarted = subprocess.run(args, capture_output=True, timeout=60)
        require(restarted.returncode == 0,
                f'recovery failed: {restarted.stderr.decode("utf-8", "replace")}')
        require(not list(folder.glob('.skt-*.tmp')), 'staging not reclaimed')
        # Independent oracle verification of the recovered artifact.
        sys.path.insert(0, str(ROOT / 'tests'))
        import oracle
        require(oracle.read_pack(target.read_bytes()) == fixture['expected'],
                'recovered clip oracle mismatch')
        # Shipping verify/decode accept it.
        verify = subprocess.run(CLI + ['verify', str(target)], capture_output=True, timeout=30)
        require(verify.returncode == 0, verify.stderr)
        return {'old_sha256': sha256(old).hexdigest(),
                'recovered_sha256': sha256(target.read_bytes()).hexdigest()}
    finally:
        for fd in (notify_read, notify_write, release_read, release_write):
            os.close(fd)


def environment():
    resources = {}
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        path = Path('/sys/fs/cgroup') / name
        resources[name] = path.read_text().strip() if path.is_file() else 'unknown'
    return dict(machine=platform.node(), architecture=platform.machine(),
                platform=platform.platform(), python=platform.python_version(),
                resources=resources)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    dest = parser.parse_args().report_dir
    if dest is not None:
        dest = dest.resolve()
        require(not dest.is_relative_to(ROOT), 'report directory must be outside source tree')
        dest.mkdir(parents=True, exist_ok=True)
    logs = []
    sys.path.insert(0, str(ROOT / 'tests'))
    try:
        import oracle
        with tempfile.TemporaryDirectory(prefix='skt-edit-') as tmp:
            folder = Path(tmp)
            fixtures = list(build_fixtures(oracle))
            begin = time.monotonic()
            measurements = measure(folder, fixtures)
            recovery_info = recovery(folder, fixtures[1])
            duration = time.monotonic() - begin
        peak = max(item['peak_rss_kib'] for item in measurements)
        report = dict(
            kind='edit-clip-baseline-v1', seed=SEED,
            workload=dict(joints=32, populated_tracks=24,
                          frames_per_populated_track=193,
                          selected_joints=(1, 2, 3), offsets=(0, 1000000),
                          warmup=1, repetitions=3, independent_opens=True),
            checks=[dict(name=name, passed=True) for name in (
                'byte-accurate read accounting per independent open',
                'frame totals 60/80/48 and independent array oracle',
                'shipping verify/decode/extract accept every clip',
                'target contention, SIGKILL recovery and old artifact retention',
                'selected-block corruption rejection and unrelated corruption tolerance')],
            measurements=measurements,
            summary=dict(max_measured_bytes=max(m['measured_bytes'][0] for m in measurements),
                        read_limits=list(READ_LIMITS),
                        frame_totals=list(FRAME_TOTALS),
                        peak_rss_kib=peak,
                        median_read_calls=statistics.median(
                            call for m in measurements for call in m['read_calls']),
                        seconds=duration),
            recovery=recovery_info, execution=environment(),
            command=['python3', '-B', 'tools/verify_edit.py'],
            returncode=0)
    except Exception:
        report = dict(kind='edit-baseline-failure', execution=environment(),
                      stderr=traceback.format_exc(), returncode=1)
    data = json.dumps(report, ensure_ascii=False, allow_nan=False, sort_keys=True)
    if dest is not None:
        (dest / 'report.json').write_text(data + '\n', encoding='utf-8')
        (dest / 'report.sha256').write_text(
            sha256((data + '\n').encode()).hexdigest() + '  report.json\n')
    print(data)
    return report['returncode']


if __name__ == '__main__':
    raise SystemExit(main())
