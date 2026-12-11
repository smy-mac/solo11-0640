#!/usr/bin/env python3
"""Offline space and contract regression for the bounded SKT1 workstation.

Implements the acceptance measurement from the task specification:

* seed 510673's three baseline animations (32 joints, 24 non-empty tracks,
  193 frames each) are encoded to SKT1 through the existing library entry;
  each pack also gets a copy with only the lowest bit of its last byte
  flipped;
* good and bad packs are fed from a non-addressable binary read end whose
  per-return upper bounds cycle 1, 17, 257, 4093, 65536;
* the ``verify`` equivalent (``Session('decode', ...)`` with no output
  target) and the ``decode`` equivalent (same entry with a file target) are
  measured per animation;
* each entry/sample/kind combination gets one warm-up worker process and then
  three measured fresh processes with independent temporary directories; the
  reported peak is the maximum of the three peaks of the sum of logical
  lengths of all still-existing or still-open private staging files;
* ceilings are 1024 / 8192 / 98304 bytes in baseline generation order;
* content is checked against the independent ``tests/oracle.py`` interpreter
  and reference SHA-256 vectors; corrupted packs must reject with the frozen
  ``(category, zero-based offset)`` and write zero raw bytes;
* chunk-sweep error equivalence, synchronous block events, failure-reset
  reuse and CLI publish/recovery (rejection preservation, lock contention,
  SIGKILL before replace, rerun recovery) are exercised.

Exit code 0 means every check passed.  The final JSON report is printed to
stdout; ``--report-dir`` additionally writes ``space-report.json`` and its
sha256 sidecar.
"""
import argparse
import json
import os
import random
import select
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from hashlib import sha256
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))

import seed_fixtures as sf  # noqa: E402
from skeletal_keyframe_tracks import CodecError, Session, transfer  # noqa: E402
from skeletal_keyframe_tracks.codec import CHUNK  # noqa: E402

PYTHON = sys.executable or '/proc/self/exe'
TOOL = Path(__file__).resolve()
CLI = [PYTHON, '-B', '-m', 'skeletal_keyframe_tracks']


def log(message):
    print(f'[space-regression] {message}', file=sys.stderr, flush=True)


def sha256_bytes(data):
    return sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# In-process contract checks
# ---------------------------------------------------------------------------

class FixedChunkReader(sf.CappedReader):
    """Capped reader that returns at most ``chunk`` bytes per call."""

    def __init__(self, data, chunk):
        super().__init__(data, caps=(chunk,))


def run_with_chunks(data, chunk):
    events = []
    sink = __import__('io').BytesIO()
    session = Session('decode', sink, lambda event, _payload: events.append(event))
    store = session.spool
    reader = FixedChunkReader(data, chunk)
    result = error = None
    try:
        while True:
            chunk_data = reader.read(CHUNK)
            if not chunk_data:
                result = session.finish()
                break
            session.feed(chunk_data)
    except CodecError as exc:
        error = (exc.category, exc.offset)
    finally:
        session.close()
    return dict(result=result, error=error, events=events,
                output=sink.getvalue(), store_peak_file=store.peak_file,
                store_peak_mem=store.peak_mem, max_request=reader.max_request)


def contract_chunk_sweep(cases):
    """Every malformed summary/trailing case must match frozen vectors under
    arbitrary fixed chunk splits (including byte-at-a-time)."""
    checks = []
    chunk_sizes = (1, 2, 3, 17, 64, 257, 4093)
    for case in cases:
        v = case['variant']
        for kind, data, expected_error, expect_output in (
                ('good', case['skt'], None, case['raw']),
                ('bad-last', case['bad'], case['bad_error'], None),
                ('trailing', case['trailing'], case['trailing_error'], None)):
            for chunk in chunk_sizes:
                run = run_with_chunks(data, chunk)
                name = f'chunk v{v} {kind} chunk={chunk}'
                ok = True
                detail = {}
                if expected_error is None:
                    ok = run['error'] is None and run['result'] is not None
                    detail['error'] = run['error']
                    if ok:
                        ok = (run['result']['raw_sha256'] == case['raw_sha256']
                              and run['result']['joints'] == sf.JOINTS
                              and run['result']['frames'] == sf.TOTAL_FRAMES
                              and run['output'] == expect_output
                              and run['events'] == ['skeleton'] + ['block'] * sf.TOTAL_BLOCK_EVENTS)
                        detail['raw_sha256'] = run['result']['raw_sha256']
                else:
                    ok = (run['error'] == expected_error
                          and run['output'] == b''
                          and run['events'] == ['skeleton'] + ['block'] * sf.TOTAL_BLOCK_EVENTS)
                    detail['error'] = run['error']
                    detail['expected'] = list(expected_error)
                checks.append(dict(name=name, passed=bool(ok), detail=detail))
                if not ok:
                    log(f'CHUNK FAIL {name}: {detail}')
    return checks


def contract_reset_reuse(cases):
    """A failed session must reset and decode a different good input."""
    checks = []
    bad0 = cases[0]['bad']
    good2 = cases[2]
    events = []
    sink = __import__('io').BytesIO()
    session = Session('decode', sink, lambda event, _p: events.append(event))
    reader = sf.CappedReader(bad0)
    error = None
    try:
        while True:
            chunk = reader.read(CHUNK)
            if not chunk:
                session.finish()
                break
            session.feed(chunk)
    except CodecError as exc:
        error = (exc.category, exc.offset)
    finally:
        session.close()
    checks.append(dict(name='reset: failure on v0 bad-last reports frozen error',
                       passed=error == cases[0]['bad_error'], detail={'error': error}))

    # Reset after a truncated prefix, then a fresh good v2 decode with a new
    # receiver and a new output sink.
    events2 = []
    sink2 = __import__('io').BytesIO()
    session.reset(sink2, lambda event, _p: events2.append(event))
    try:
        session.feed(cases[0]['skt'][:5])
        try:
            session.finish()
            truncated = None
        except CodecError as exc:
            truncated = (exc.category, exc.offset)
        checks.append(dict(name='reset: truncated prefix reports truncated@5',
                           passed=truncated == ('truncated', 5), detail={'error': truncated}))
        # The failed terminal session cannot accept more feeds; reset again
        # and use the other animation.
        events3 = []
        sink3 = __import__('io').BytesIO()
        session.reset(sink3, lambda event, _p: events3.append(event))
        reader2 = sf.CappedReader(good2['skt'])
        result = None
        while True:
            chunk = reader2.read(CHUNK)
            if not chunk:
                result = session.finish()
                break
            session.feed(chunk)
        ok = (result is not None
              and result['raw_sha256'] == good2['raw_sha256']
              and sink3.getvalue() == good2['raw']
              and events3 == ['skeleton'] + ['block'] * sf.TOTAL_BLOCK_EVENTS)
        checks.append(dict(name='reset: new input v2 decodes byte-identically',
                           passed=ok,
                           detail={'raw_sha256': result and result['raw_sha256'],
                                   'output_bytes': len(sink3.getvalue())}))
    finally:
        session.close()
    return checks


def contract_store_bounds():
    """BlockStore keeps its in-memory prefix under the fixed ceiling and its
    spill suffix replays the exact record stream."""
    from skeletal_keyframe_tracks.codec import BlockStore, HEAD
    checks = []
    store = BlockStore(mem_limit=4096)
    records = []
    rng = random.Random(99)
    total = 0
    for i in range(40):
        length = rng.randrange(0, 120)
        record = HEAD.pack(b'B', 1 + (i % 32), i % 64, 1 + i % 64, length) \
            + bytes(rng.randrange(256) for _ in range(length)) + b'\x00\x00\x00\x00'
        records.append(record)
        total += len(record)
        store.append(record)
        assert len(store.mem) <= 4096
    replayed = b''.join(store.records())
    ok = replayed == b''.join(records)
    checks.append(dict(name='store: bounded mem prefix + spill replays exactly',
                       passed=ok and store.peak_mem <= 4096
                       and store.peak_file == total - store.peak_mem,
                       detail={'total': total, 'peak_mem': store.peak_mem,
                               'peak_file': store.peak_file}))
    store.close()
    return checks


def run_contract_checks(cases):
    checks = []
    checks += contract_chunk_sweep(cases)
    checks += contract_reset_reuse(cases)
    checks += contract_store_bounds()
    return checks


# ---------------------------------------------------------------------------
# Worker process: one entry/sample/kind measurement
# ---------------------------------------------------------------------------

class StagingSampler(threading.Thread):
    """Poll the independent temp directory and /proc/self/fd, summing unique
    regular-file logical lengths of private staging files.  The delivered
    final SKR1 (``output_path``) is explicitly excluded."""

    def __init__(self, run_dir, output_identity, output_path=None):
        super().__init__(daemon=True)
        self.run_dir = str(run_dir)
        self.output_identity = output_identity
        self.output_path = os.path.abspath(str(output_path)) if output_path else None
        self.stop_event = threading.Event()
        self.peak = 0
        self.samples = 0

    def _snapshot(self):
        sizes = {}
        run_dir_abs = os.path.abspath(self.run_dir)

        def add(st):
            sizes[(st.st_dev, st.st_ino)] = st.st_size

        # Named private files still present under the independent temp dir.
        for root, _dirs, files in os.walk(self.run_dir):
            for name in files:
                path = os.path.join(root, name)
                if self.output_path is not None and os.path.abspath(path) == self.output_path:
                    continue
                try:
                    st = os.stat(path)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    add(st)
        # Still-open private staging files, including TemporaryFile's
        # immediately-unlinked name (readlink carries " (deleted)").
        fd_dir = '/proc/self/fd'
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            fds = []
        for fd in fds:
            link = os.path.join(fd_dir, fd)
            try:
                target = os.readlink(link)
                st = os.stat(link)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            identity = (st.st_dev, st.st_ino)
            if self.output_identity is not None and identity == self.output_identity:
                continue
            deleted = target.endswith(' (deleted)')
            clean = target[:-len(' (deleted)')] if deleted else target
            try:
                inside = os.path.commonpath([os.path.abspath(clean), run_dir_abs]) == run_dir_abs
            except ValueError:
                inside = False
            if deleted or inside:
                add(st)
        return sum(sizes.values())

    def run(self):
        try:
            sys.setswitchinterval(0.0002)
        except (AttributeError, ValueError):
            pass
        while not self.stop_event.is_set():
            try:
                self.peak = max(self.peak, self._snapshot())
                self.samples += 1
            except Exception:
                pass
            self.stop_event.wait(0.001)

    def stop(self):
        self.stop_event.set()
        self.join(timeout=2)
        self.peak = max(self.peak, self._snapshot())


def worker_main(args):
    fixtures = Path(args.fixtures)
    run_dir = Path(args.run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    v = args.variant
    if args.kind == 'good':
        data = (fixtures / f'v{v}.skt').read_bytes()
    elif args.kind == 'bad':
        data = (fixtures / f'v{v}.bad').read_bytes()
    else:
        raise ValueError(args.kind)
    raw = (fixtures / f'v{v}.raw').read_bytes()

    output_file = None
    output_identity = None
    output_path = None
    if args.entry == 'decode':
        output_path = run_dir / 'out.skr'
        output_file = open(output_path, 'wb')
        out_stat = os.fstat(output_file.fileno())
        output_identity = (out_stat.st_dev, out_stat.st_ino)

    sampler = StagingSampler(run_dir, output_identity, output_path)
    sampler.start()
    events = []
    session = Session('decode', output_file, lambda event, _payload: events.append(event))
    store = session.spool
    reader = sf.CappedReader(data)
    result = None
    error = None
    try:
        while True:
            chunk = reader.read(CHUNK)
            if not chunk:
                result = session.finish()
                break
            session.feed(chunk)
    except CodecError as exc:
        error = [exc.category, exc.offset]
    except BaseException:  # report unexpected worker failure
        sampler.stop()
        if output_file is not None and not output_file.closed:
            output_file.close()
        Path(args.result).write_text(json.dumps(dict(
            worker_error=traceback.format_exc(), pid=os.getpid())))
        return 2
    finally:
        session.close()
        if output_file is not None and not output_file.closed:
            output_file.flush()
            os.fsync(output_file.fileno())
            output_file.close()
    sampler.stop()

    out_bytes = output_path.read_bytes() if output_path is not None else b''
    report = dict(
        pid=os.getpid(),
        entry=args.entry, variant=v, kind=args.kind,
        accepted=error is None,
        error=error,
        result=result,
        event_count=len(events),
        events=events,
        output_bytes=len(out_bytes),
        output_sha256=sha256_bytes(out_bytes),
        output_matches_raw=out_bytes == raw,
        max_read_request=reader.max_request,
        read_calls=reader.read_calls,
        scan_peak=sampler.peak,
        scan_samples=sampler.samples,
        store_peak_file=store.peak_file,
        store_peak_mem=store.peak_mem,
        mem_limit=store.mem_limit,
        run_dir=str(run_dir),
    )
    Path(args.result).write_text(json.dumps(report, sort_keys=True))
    return 0


# ---------------------------------------------------------------------------
# CLI publication / recovery checks
# ---------------------------------------------------------------------------

def run_cli(args, *, input_bytes=None, env=None, timeout=60):
    return subprocess.run(CLI + args, input=input_bytes, capture_output=True,
                           env=env, cwd=str(ROOT), timeout=timeout)


def cli_recovery_checks(work, cases):
    checks = []
    cli_dir = work / 'cli'
    cli_dir.mkdir(parents=True, exist_ok=True)
    case = cases[0]
    skt_path = cli_dir / 'v0.skt'
    bad_path = cli_dir / 'v0.bad'
    raw_path = cli_dir / 'v0.raw'
    skt_path.write_bytes(case['skt'])
    bad_path.write_bytes(case['bad'])
    raw_path.write_bytes(case['raw'])
    target = cli_dir / 'target.skr'
    old = b'previous generation\x00\xff'
    clean_env = dict(os.environ)
    clean_env.pop('SKT_TEST_BARRIER', None)

    # 1. Rejected stdin decode preserves an existing target byte-for-byte and
    #    leaves no staging temp behind.
    target.write_bytes(old)
    proc = run_cli(['decode', '-', '-o', str(target)],
                   input_bytes=case['bad'], env=clean_env)
    preserved = target.read_bytes() == old
    temps = list(cli_dir.glob('.skt-*.tmp'))
    checks.append(dict(name='cli: bad stdin decode rejects and preserves old target',
                       passed=proc.returncode == 1 and b'wire-sha256' in proc.stderr
                       and preserved and not temps,
                       detail={'rc': proc.returncode,
                               'stderr': proc.stderr.decode('utf-8', 'replace')[:200],
                               'preserved': preserved, 'tmp_left': len(temps)}))

    # 2. verify CLI on good and corrupted files / stdin.
    good_verify = run_cli(['verify', str(skt_path)], env=clean_env)
    try:
        good_json = json.loads(good_verify.stdout)
        verify_ok = (good_verify.returncode == 0 and good_json['joints'] == 32
                     and good_json['frames'] == 4632
                     and good_json['raw_sha256'] == case['raw_sha256'])
    except (json.JSONDecodeError, KeyError):
        verify_ok = False
        good_json = good_verify.stdout.decode('utf-8', 'replace')
    bad_verify = run_cli(['verify', str(bad_path)], env=clean_env)
    stdin_verify = run_cli(['verify', '-'], input_bytes=case['skt'], env=clean_env)
    checks.append(dict(name='cli: verify good/bad file and good stdin',
                       passed=verify_ok and bad_verify.returncode == 1
                       and b'wire-sha256' in bad_verify.stderr
                       and stdin_verify.returncode == 0,
                       detail={'good_rc': good_verify.returncode,
                               'good_json': good_json if isinstance(good_json, dict) else good_json[:200],
                               'bad_rc': bad_verify.returncode,
                               'bad_stderr': bad_verify.stderr.decode('utf-8', 'replace')[:160],
                               'stdin_rc': stdin_verify.returncode}))

    # 3. Barrier-held decode: lock contention from a second writer, then
    #    SIGKILL before replace; old target survives; stale tmp remains;
    #    rerun publishes the complete reference SKR1 and cleans the tmp.
    target.write_bytes(old)
    notify_read, notify_write = os.pipe()
    release_read, release_write = os.pipe()
    process = None
    try:
        barrier_env = dict(clean_env, SKT_TEST_BARRIER=f'{notify_write},{release_read}')
        process = subprocess.Popen(
            CLI + ['decode', str(skt_path), '-o', str(target)],
            cwd=str(ROOT), env=barrier_env,
            pass_fds=(notify_write, release_read), start_new_session=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        os.close(notify_write)
        os.close(release_read)
        notify_write = release_read = -1
        ready, _, _ = select.select([notify_read], [], [], 20)
        reached = bool(ready) and os.read(notify_read, 1) == b'!'
        checks.append(dict(name='cli: barrier reached before atomic replace',
                           passed=reached, detail={'reached': reached}))

        conflict = run_cli(['decode', str(skt_path), '-o', str(target)], env=clean_env)
        conflict_ok = (conflict.returncode == 1 and b'target-busy' in conflict.stderr
                       and target.read_bytes() == old)
        checks.append(dict(name='cli: concurrent same-target publish gets target-busy',
                           passed=conflict_ok,
                           detail={'rc': conflict.returncode,
                                   'stderr': conflict.stderr.decode('utf-8', 'replace')[:160],
                                   'old_preserved': target.read_bytes() == old}))

        os.killpg(process.pid, signal.SIGKILL)
        stdout, stderr = process.communicate(timeout=20)
        killed_rc = process.returncode
        process = None
        killed_preserved = target.read_bytes() == old
        leftover_temps = list(cli_dir.glob('.skt-*.tmp'))
        checks.append(dict(name='cli: SIGKILL before replace preserves old target and leaves staging',
                           passed=killed_rc == -signal.SIGKILL and killed_preserved
                           and bool(leftover_temps),
                           detail={'rc': killed_rc, 'preserved': killed_preserved,
                                   'leftover_temps': [p.name for p in leftover_temps],
                                   'stderr': stderr.decode('utf-8', 'replace')[:160]}))
    finally:
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate(timeout=10)
        for fd in (notify_read, notify_write, release_read, release_write):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass

    rerun = run_cli(['decode', str(skt_path), '-o', str(target)], env=clean_env, timeout=120)
    published = target.read_bytes()
    rerun_temps = list(cli_dir.glob('.skt-*.tmp'))
    locks = list(cli_dir.glob('.skt-*.lock'))
    checks.append(dict(name='cli: rerun after failure publishes byte-identical reference SKR1',
                       passed=rerun.returncode == 0 and published == case['raw']
                       and not rerun_temps and bool(locks),
                       detail={'rc': rerun.returncode,
                               'stderr': rerun.stderr.decode('utf-8', 'replace')[:200],
                               'published_sha256': sha256_bytes(published),
                               'reference_sha256': case['raw_sha256'],
                               'tmp_left': [p.name for p in rerun_temps],
                               'lock_kept': [p.name for p in locks]}))

    # 4. Writing to a directory target / symlink target is refused and the
    #    existing regular target is untouched (semantics from the unit CLI
    #    test, re-checked at the regression level).
    subdir = cli_dir / 'subdir'
    subdir.mkdir(exist_ok=True)
    link = cli_dir / 'link'
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(target)
    for destination, label in ((subdir, 'directory'), (link, 'symlink')):
        before = target.read_bytes()
        refused = run_cli(['decode', str(skt_path), '-o', str(destination)], env=clean_env)
        checks.append(dict(name=f'cli: {label} destination refused without touching target',
                           passed=refused.returncode != 0 and target.read_bytes() == before,
                           detail={'rc': refused.returncode,
                                   'stderr': refused.stderr.decode('utf-8', 'replace')[:160]}))
    return checks


# ---------------------------------------------------------------------------
# Space measurement orchestration
# ---------------------------------------------------------------------------

def spawn_worker(work, entry, variant, kind, rep, measured):
    run_dir = work / 'runs' / f'{entry}-v{variant}-{kind}-{rep}'
    result_path = work / 'results' / f'{entry}-v{variant}-{kind}-{rep}.json'
    run_dir.mkdir(parents=True, exist_ok=True)
    result_path.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env['TMPDIR'] = str(run_dir)
    env.pop('SKT_TEST_BARRIER', None)
    cmd = [PYTHON, '-B', str(TOOL), '--worker',
           '--entry', entry, '--variant', str(variant), '--kind', kind,
           '--fixtures', str(work / 'fixtures'),
           '--run-dir', str(run_dir), '--result', str(result_path)]
    proc = subprocess.run(cmd, capture_output=True, env=env, cwd=str(ROOT),
                          timeout=180)
    if proc.returncode != 0 or not result_path.exists():
        raise RuntimeError(
            f'worker failed {entry} v{variant} {kind} rep={rep} rc={proc.returncode}\n'
            f'stdout={proc.stdout.decode("utf-8", "replace")[-800:]}\n'
            f'stderr={proc.stderr.decode("utf-8", "replace")[-1600:]}')
    return json.loads(result_path.read_text())


def space_measurement(work, cases):
    fixtures = work / 'fixtures'
    fixtures.mkdir(parents=True, exist_ok=True)
    for case in cases:
        v = case['variant']
        (fixtures / f'v{v}.raw').write_bytes(case['raw'])
        (fixtures / f'v{v}.skt').write_bytes(case['skt'])
        (fixtures / f'v{v}.bad').write_bytes(case['bad'])

    records = []
    checks = []
    combos = [(entry, v, kind)
              for entry in ('verify', 'decode')
              for v in range(3)
              for kind in ('good', 'bad')]
    for entry, v, kind in combos:
        expected_error = cases[v]['bad_error'] if kind == 'bad' else None
        # One warm-up worker per combination (its result is still validated).
        warm = spawn_worker(work, entry, v, kind, 'warmup', False)
        warm_ok = validate_worker(warm, cases[v], entry, kind, expected_error)
        checks.append(dict(name=f'space warmup {entry} v{v} {kind} accepted-contract',
                           passed=warm_ok, detail={'warm_error': warm.get('error'),
                                                  'warm_scan_peak': warm.get('scan_peak')}))
        runs = []
        for rep in range(3):
            report = spawn_worker(work, entry, v, kind, rep, True)
            runs.append(report)
            ok = validate_worker(report, cases[v], entry, kind, expected_error)
            checks.append(dict(name=f'space run {entry} v{v} {kind} #{rep}: content contract',
                               passed=ok,
                               detail={'error': report.get('error'),
                                       'event_count': report.get('event_count'),
                                       'output_bytes': report.get('output_bytes'),
                                       'output_matches_raw': report.get('output_matches_raw'),
                                       'max_read_request': report.get('max_read_request')}))
        scan_peak = max(r['scan_peak'] for r in runs)
        exact_peak = max(r['store_peak_file'] for r in runs)
        mem_peak = max(r['store_peak_mem'] for r in runs)
        limit = sf.STAGING_LIMITS[v]
        passed = (scan_peak <= limit and exact_peak <= limit
                  and mem_peak <= sf.RESTORE_MEM_CEILING
                  and all(r['max_read_request'] <= CHUNK for r in runs))
        checks.append(dict(
            name=f'space ceiling {entry} v{v} {kind} <= {limit} bytes (max of 3)',
            passed=passed,
            detail=dict(limit=limit, scan_peak_max=scan_peak,
                        exact_store_peak_max=exact_peak, mem_peak_max=mem_peak,
                        run_scan_peaks=[r['scan_peak'] for r in runs],
                        run_store_peaks=[r['store_peak_file'] for r in runs],
                        run_mem_peaks=[r['store_peak_mem'] for r in runs],
                        max_read_requests=[r['max_read_request'] for r in runs])))
        records.append(dict(entry=entry, variant=v, kind=kind, limit=limit,
                            scan_peak_max=scan_peak, exact_store_peak_max=exact_peak,
                            mem_peak_max=mem_peak,
                            runs=[{k: r[k] for k in ('scan_peak', 'store_peak_file',
                                                     'store_peak_mem', 'max_read_request',
                                                     'accepted', 'error', 'event_count',
                                                     'output_bytes', 'output_matches_raw')}
                                  for r in runs],
                            warmup={k: warm[k] for k in ('scan_peak', 'store_peak_file',
                                                         'store_peak_mem', 'accepted', 'error')}))
        log(f'{entry:6s} v{v} {kind:4s}: scan_peak={scan_peak:6d} exact={exact_peak:6d} '
            f'mem={mem_peak:6d} limit={limit:6d} -> {"PASS" if passed else "FAIL"}')
    return checks, records


def validate_worker(report, case, entry, kind, expected_error):
    if report.get('worker_error'):
        return False
    if kind == 'good':
        result = report.get('result') or {}
        return (report.get('accepted') is True and report.get('error') is None
                and result.get('raw_sha256') == case['raw_sha256']
                and result.get('joints') == sf.JOINTS and result.get('frames') == sf.TOTAL_FRAMES
                and report.get('event_count') == sf.TOTAL_BLOCK_EVENTS + 1
                and report.get('max_read_request') <= CHUNK
                and (entry == 'verify' or (report.get('output_bytes') == len(case['raw'])
                                          and report.get('output_matches_raw') is True)))
    return (report.get('accepted') is False and report.get('error') == list(expected_error)
            and report.get('event_count') == sf.TOTAL_BLOCK_EVENTS + 1
            and report.get('output_bytes') == 0
            and report.get('max_read_request') <= CHUNK)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def build_report(args):
    started = time.monotonic()
    work = Path(args.work_dir) if args.work_dir else Path(
        tempfile.mkdtemp(prefix='skt-space-'))
    work.mkdir(parents=True, exist_ok=True)
    logs = []
    try:
        cases = sf.build_case_set(transfer)
        reference = [dict(variant=c['variant'], raw_bytes=len(c['raw']),
                          skt_bytes=len(c['skt']), raw_sha256=c['raw_sha256'],
                          bad_error=c['bad_error'], trailing_error=c['trailing_error'])
                     for c in cases]
        log('reference fixtures built and independently verified by oracle')

        contract_checks = run_contract_checks(cases)
        log(f'in-process contract checks: '
            f'{sum(c["passed"] for c in contract_checks)}/{len(contract_checks)} passed')

        space_checks, space_records = space_measurement(work, cases)
        log(f'space measurement checks: '
            f'{sum(c["passed"] for c in space_checks)}/{len(space_checks)} passed')

        recovery_checks = cli_recovery_checks(work, cases)
        log(f'CLI recovery checks: '
            f'{sum(c["passed"] for c in recovery_checks)}/{len(recovery_checks)} passed')

        checks = contract_checks + space_checks + recovery_checks
        report = dict(
            kind='skt-space-regression-v1',
            passed=all(c['passed'] for c in checks),
            python=sys.version.split()[0],
            executable=PYTHON,
            cpu_count=os.cpu_count(),
            cgroup_cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text().strip()
                if Path('/sys/fs/cgroup/cpu.max').is_file() else 'unknown',
            cgroup_memory_max=Path('/sys/fs/cgroup/memory.max').read_text().strip()
                if Path('/sys/fs/cgroup/memory.max').is_file() else 'unknown',
            seed=sf.SEED,
            limits=dict(staging=dict(zip(('v0', 'v1', 'v2'), sf.STAGING_LIMITS)),
                        restore_mem_bytes=sf.RESTORE_MEM_CEILING,
                        io_request_max=CHUNK,
                        read_caps=list(sf.READ_CAPS)),
            reference=reference,
            space=space_records,
            checks=checks,
            check_counts=dict(total=len(checks), passed=sum(c['passed'] for c in checks),
                               failed=sum(not c['passed'] for c in checks)),
            elapsed_seconds=round(time.monotonic() - started, 3),
            work_dir=str(work),
            source_sha256={str(p.relative_to(ROOT)): sha256_bytes(p.read_bytes())
                           for p in [ROOT / 'skeletal_keyframe_tracks' / 'codec.py',
                                     ROOT / 'skeletal_keyframe_tracks' / '__main__.py',
                                     ROOT / 'skeletal_keyframe_tracks' / 'publish.py',
                                     ROOT / 'tests' / 'seed_fixtures.py',
                                     ROOT / 'tools' / 'space_regression.py']
                           if p.is_file()})
        return report
    except Exception:
        return dict(kind='skt-space-regression-failure', passed=False,
                    error=traceback.format_exc(), work_dir=str(work))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--entry', choices=('verify', 'decode'), help=argparse.SUPPRESS)
    parser.add_argument('--variant', type=int, choices=(0, 1, 2), help=argparse.SUPPRESS)
    parser.add_argument('--kind', choices=('good', 'bad'), help=argparse.SUPPRESS)
    parser.add_argument('--fixtures', help=argparse.SUPPRESS)
    parser.add_argument('--run-dir', help=argparse.SUPPRESS)
    parser.add_argument('--result', help=argparse.SUPPRESS)
    parser.add_argument('--report-dir', type=Path, help='write space-report.json here')
    parser.add_argument('--work-dir', type=Path, help='keep/use this measurement work dir')
    args = parser.parse_args(argv)

    if args.worker:
        return worker_main(args)

    report = build_report(args)
    data = json.dumps(report, ensure_ascii=False, allow_nan=False, sort_keys=True)
    if args.report_dir is not None:
        dest = args.report_dir.resolve()
        dest.mkdir(parents=True, exist_ok=True)
        (dest / 'space-report.json').write_text(data + '\n', encoding='utf-8')
        (dest / 'space-report.sha256').write_text(
            sha256_bytes((data + '\n').encode()) + '  space-report.json\n', encoding='utf-8')
    print(data)
    return 0 if report.get('passed') else 1


if __name__ == '__main__':
    raise SystemExit(main())
