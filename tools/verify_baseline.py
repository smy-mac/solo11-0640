"""Compile, test, exercise crash recovery and measure the offline codec."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import random
import select
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable or '/proc/self/exe'
SEED = 510673
STARTED = time.monotonic()
CLI = [PYTHON, '-B', '-m', 'skeletal_keyframe_tracks']


def remaining(limit):
    left = min(limit, 600 - (time.monotonic() - STARTED))
    if left <= 0:
        raise TimeoutError('suite deadline')
    return left


def require(test, description):
    if not test:
        raise AssertionError(description)


def res(command, code, out, err):
    return dict(command=command, returncode=code, stdout=out.decode('utf-8', 'replace'),
                stderr=err.decode('utf-8', 'replace'))


def capture(command, logs, *, env=None):
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True, env=env) as process:
        try:
            out, err = process.communicate(timeout=remaining(90))
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                out, err = process.communicate(timeout=10)
                logs.append(res(command, process.returncode, out, err))
        result = res(command, process.returncode, out, err)
        logs.append(result)
        return result


def fixtures(oracle):
    rng = random.Random(SEED)
    bones = [(i, 0xffffffff if i % 8 == 0 else i-1) for i in range(32)]
    for variant in range(3):
        tracks = []
        for joint, _ in bones:
            track = []
            tick = -1400 + joint
            if joint % 4:
                for i in range(193):
                    if variant == 0:
                        tick = 3*i-210
                        t, r = (2, -4, i//47), (0, 0, 0, 32767)
                    elif variant == 1:
                        tick += 1 + (i*i + joint) % 19
                        t = (i, -i, joint) if (i+joint) % 5 == 0 else None
                        r = (-i, 0, joint, 32767) if i % 7 == 0 else None
                    else:
                        tick += rng.randrange(1, 1000)
                        edge = i % 31
                        t = (-(1 << 31), (1 << 31)-1, 0) if edge == 0 else tuple(
                            rng.randrange(-(1 << 31), 1 << 31) for _ in range(3))
                        r = (32767, -32768, 0, 0) if edge == 1 else tuple(
                            rng.randrange(-32768, 32768) for _ in range(4))
                        if edge == 2:
                            t = ((1 << 31)-1, -(1 << 31), 0)
                    track.append((tick, t, r))
            tracks.append(track)
        raw = oracle.raw_bytes(bones, tracks)
        start, end = tracks[1][60][0], tracks[1][70][0]
        yield raw, start, end, oracle.interval(raw, 1, start, end)


def recovery(folder, raw, oracle, logs):
    source = folder/'raw'
    encoded = folder/'pack'
    output = folder/'result'
    source.write_bytes(raw)
    expected = {'encode': raw, 'decode': raw, 'extract': oracle.interval(raw, 1, -21, 11)}
    old = b'previous generation\x00\xff'
    results = []
    for mode, src, dst in [('encode', source, encoded), ('decode', encoded, output),
                           ('extract', encoded, output)]:
        dst.write_bytes(old)
        args = CLI+[mode, str(src), '-o', str(dst)]
        if mode == 'extract':
            args += ['--joint', '1', '--start', '-21', '--end', '11']
        notify_read, notify_write = os.pipe()
        release_read, release_write = os.pipe()
        env = dict(os.environ, SKT_TEST_BARRIER=f'{notify_write},{release_read}')
        try:
            with subprocess.Popen(args, pass_fds=(notify_write, release_read), start_new_session=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env) as process:
                try:
                    ready, _, _ = select.select([notify_read], [], [], remaining(10))
                    require(ready and os.read(notify_read, 1) == b'!', 'publish barrier not reached')
                    conflict = capture(args, logs)
                    require(conflict['returncode'] == 1 and 'target-busy' in conflict['stderr'], 'lock contention')
                    require(dst.read_bytes() == old, 'output changed before publication')
                finally:
                    if process.poll() is None:
                        os.kill(process.pid, signal.SIGKILL)
                    out, err = process.communicate(timeout=remaining(10))
                    logs.append(res(args, process.returncode, out, err) | {'barrier_pid': process.pid})
                require(process.returncode == -signal.SIGKILL, 'expected SIGKILL')
            require(dst.read_bytes() == old, 'previous output lost on SIGKILL')
            require(any(folder.glob('.skt-*.tmp')), 'expected interrupted staging file')
        finally:
            for fd in (notify_read, notify_write, release_read, release_write):
                os.close(fd)
        restarted = capture(args, logs)
        require(restarted['returncode'] == 0, 'publish recovery')
        data = dst.read_bytes()
        require((oracle.read_pack(data) if mode == 'encode' else data) == expected[mode], 'independent recovery verification')
        require(not list(folder.glob('.skt-*.tmp')), 'staging recovery')
        results.append({'mode': mode, 'pid': process.pid, 'signal': signal.SIGKILL.value,
                        'preserved_sha256': sha256(old).hexdigest(), 'recovered_sha256': sha256(data).hexdigest()})
    return results


class FixedReads:
    def __init__(self, source):
        self.source = source
        self.step = 0

    def read(self, n):
        sizes = (1, 17, 257, 4093, 65536)
        size = sizes[self.step % len(sizes)]
        self.step += 1
        return self.source.read(min(size, n))

    def fileno(self):
        return self.source.fileno()


def worker(folder, fixture_set, publish, oracle, release):
    require(os.read(release, 1) == b'', 'invalid start barrier')
    os.close(release)
    operations = []
    for i, (raw, start, end, expected) in enumerate(fixture_set):
        source = folder/f'{i}.raw'
        encoded = folder/f'{i}.skt'
        decoded = folder/f'{i}.skr'
        cut = folder/f'{i}.cut'
        with source.open('rb', buffering=0) as inp:
            encoded_info = publish('encode', FixedReads(inp), encoded)
        with encoded.open('rb', buffering=0) as inp:
            decoded_info = publish('decode', FixedReads(inp), decoded)
            extracted_info = publish('extract', inp, cut, joint=1, start=start, end=end)
        operations.append((encoded_info, decoded_info, extracted_info, encoded, decoded, cut, raw, expected))
    finish = time.monotonic_ns()
    for enc, dec, ext, encoded, decoded, cut, raw, expected in operations:
        require(enc == dec and dec['raw_sha256'] == sha256(raw).hexdigest(), 'full digest')
        require(ext['scope'] == 'local' and ext['blocks'] == 2 and ext['raw_sha256'] == sha256(expected).hexdigest(),
                'local report')
        require(oracle.read_pack(encoded.read_bytes()) == decoded.read_bytes() == raw, 'full array oracle')
        require(cut.read_bytes() == expected, 'interval array oracle')
    print(json.dumps({'finished_ns': finish, 'verified_packs': len(operations)}), flush=True)


def round_trip(folder, fixture_set, publish, oracle, logs):
    folder.mkdir()
    workers = {}
    measurements = []
    begin = time.monotonic()
    ready_read, ready_write = os.pipe()
    release_read, release_write = os.pipe()
    try:
        for i in range(2):
            path = folder/str(i)
            path.mkdir()
            for j, (raw, _, _, _) in enumerate(fixture_set):
                (path/f'{j}.raw').write_bytes(raw)
            pid = os.fork()
            if pid == 0:
                try:
                    os.close(ready_read)
                    os.close(release_write)
                    for fd, label in [(1, 'stdout'), (2, 'stderr')]:
                        with (path/label).open('wb') as file:
                            os.dup2(file.fileno(), fd)
                    os.write(ready_write, b'!')
                    os.close(ready_write)
                    worker(path, fixture_set, publish, oracle, release_read)
                    os._exit(0)
                except BaseException:
                    traceback.print_exc()
                    os._exit(1)
            workers[pid] = path
        os.close(ready_write)
        ready_write = None
        os.close(release_read)
        release_read = None
        ready = b''
        while len(ready) < 2:
            readable, _, _ = select.select([ready_read], [], [], remaining(90-(time.monotonic()-begin)))
            require(readable, 'worker ready timeout')
            data = os.read(ready_read, 2-len(ready))
            require(data and set(data) == {ord('!')}, 'worker readiness')
            ready += data
        start_ns = time.monotonic_ns()
        os.close(release_write)
        release_write = None
        deadline = begin + 90
        while workers:
            require(time.monotonic() < deadline, 'worker deadline')
            remaining(90)
            for pid, path in list(workers.items()):
                reaped, status, usage = os.wait4(pid, os.WNOHANG)
                if not reaped:
                    continue
                del workers[pid]
                stdout, stderr = (path/'stdout').read_bytes(), (path/'stderr').read_bytes()
                code = os.waitstatus_to_exitcode(status)
                logs.append(res(['fork', 'worker', str(pid)], code, stdout, stderr))
                require(code == 0, f'worker {pid} exited {code}')
                report = json.loads(stdout)
                require(report['verified_packs'] == 3, 'worker correctness')
                unit = {'Linux': 1, 'Darwin': 1024}.get(platform.system())
                require(unit and usage.ru_maxrss > 0, 'unavailable RSS measurement')
                measurements.append(dict(pid=pid, peak_rss_kib=usage.ru_maxrss/unit, **report))
            if workers:
                time.sleep(0.005)
        duration = (max(w['finished_ns'] for w in measurements) - start_ns)/1e9
        require(duration > 0, 'invalid clock interval')
        return {'seconds': duration, 'throughput': 6/duration, 'workers': measurements}
    finally:
        for pid in workers:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid, path in workers.items():
            _, status, _ = os.wait4(pid, 0)
            out = (path/'stdout').read_bytes() if (path/'stdout').exists() else b''
            err = (path/'stderr').read_bytes() if (path/'stderr').exists() else b''
            logs.append(res(['fork', 'worker', str(pid)], os.waitstatus_to_exitcode(status), out, err))
        for fd in (ready_read, ready_write, release_read, release_write):
            if fd is not None:
                os.close(fd)


def environment():
    resources = {}
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        path = Path('/sys/fs/cgroup')/name
        resources[name] = path.read_text().strip() if path.is_file() else 'unknown'
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM):
            socket_status = 'creation-available; external routing unknown'
    except OSError as error:
        socket_status = f'creation-denied: errno {error.errno}'
    return dict(machine=platform.node(), architecture=platform.machine(), execution_platform=platform.platform(),
                host_platform=os.environ.get('BASELINE_HOST_PLATFORM', 'unknown'), python=platform.python_version(),
                image=os.environ.get('BASELINE_IMAGE', 'unknown'), image_digest=os.environ.get('BASELINE_IMAGE_DIGEST', 'unknown'),
                resources=resources, ipv4=socket_status)


def execute(folder, logs):
    import skeletal_keyframe_tracks as original
    original_path = Path(original.__file__).resolve()
    require(original_path.is_relative_to(ROOT), f'unexpected original module: {original_path}')
    copy = folder/'source'
    copy.mkdir()
    for name in ('skeletal_keyframe_tracks', 'tests', 'tools'):
        shutil.copytree(ROOT/name, copy/name, ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copy2(ROOT/'README.md', copy)
    hashes = {str(p.relative_to(copy)): sha256(p.read_bytes()).hexdigest() for p in sorted(copy.rglob('*')) if p.is_file()}
    globals_env = dict(os.environ)
    globals_env['TMPDIR'] = str(folder)
    globals_env.pop('SKT_TEST_BARRIER', None)
    os.environ.pop('SKT_TEST_BARRIER', None)
    os.chdir(copy)
    sys.path[0:0] = [str(copy), str(copy/'tests')]
    for module in list(sys.modules):
        if module == 'skeletal_keyframe_tracks' or module.startswith('skeletal_keyframe_tracks.'):
            del sys.modules[module]
    import oracle
    import skeletal_keyframe_tracks as codec
    module_path = Path(codec.__file__).resolve()
    require(module_path.is_relative_to(copy), f'unexpected isolated module: {module_path}')
    build = capture([PYTHON, '-B', '-m', 'compileall', '-q', 'skeletal_keyframe_tracks', 'tests', 'tools'], logs, env=globals_env)
    require(build['returncode'] == 0, 'compilation failed')
    tests = capture([PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v'], logs, env=globals_env)
    require(tests['returncode'] == 0, 'tests failed')
    fixture_set = list(fixtures(oracle))
    fault = folder/'recovery'
    fault.mkdir()
    crashes = recovery(fault, fixture_set[0][0], oracle, logs)
    rounds = [round_trip(folder/f'round-{i}', fixture_set, codec.publish, oracle, logs) for i in range(4)]
    measured = rounds[1:]
    inputs = [dict(sha256=sha256(raw).hexdigest(), bytes=len(raw), query=dict(joint=1, start=start, end=end))
              for raw, start, end, _ in fixture_set]
    return dict(kind='systems-baseline-v1',
                workload=dict(records=6, concurrency=2, warmup=1, repetitions=3, seed=SEED,
                              joints=32, populated_tracks=24, frames_per_populated_track=193, inputs=inputs,
                              sequential_read_sizes=[1, 17, 257, 4093, 65536]),
                checks=[dict(name=name, passed=True) for name in (
                    'isolated compile and full conformance tests', 'two synchronized workers and independent array verification',
                    'same-target contention and SIGKILL before replace for all writers',
                    'previous output retained and re-encode, decode and extract recover')],
                measurements=[dict(name='throughput', value=statistics.median(r['throughput'] for r in measured), unit='packs/s'),
                              dict(name='peak_rss', value=max(w['peak_rss_kib'] for r in measured for w in r['workers']), unit='KiB')],
                rss_definition='wait4 ru_maxrss maximum of six measured worker PIDs; Linux KiB, Darwin bytes / 1024',
                rounds=rounds, recovery=crashes, execution=environment(), source_sha256=hashes,
                import_paths=dict(workspace=str(original_path), isolated=str(module_path)), logs=logs,
                command=['python3', '-B', 'tools/verify_baseline.py'], argv=sys.argv[:], returncode=0)


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--report-dir', type=Path)
    dest = args.parse_args().report_dir
    if dest is not None:
        dest = dest.resolve()
        require(not dest.is_relative_to(ROOT), 'report directory must be outside source tree')
        dest.mkdir(parents=True, exist_ok=True)
    logs = []
    sys.path.insert(0, str(ROOT))
    try:
        with tempfile.TemporaryDirectory(prefix='skt-baseline-') as temp:
            try:
                report = execute(Path(temp), logs)
            finally:
                os.chdir(ROOT)
    except Exception:
        report = dict(kind='baseline-failure', execution=environment(), logs=logs, stderr=traceback.format_exc(), returncode=1)
    data = json.dumps(report, ensure_ascii=False, allow_nan=False, sort_keys=True)
    if dest is not None:
        (dest/'report.json').write_text(data+'\n', encoding='utf-8')
        (dest/'report.sha256').write_text(sha256((data+'\n').encode()).hexdigest()+'  report.json\n')
    print(data)
    return report['returncode']


if __name__ == '__main__':
    raise SystemExit(main())
