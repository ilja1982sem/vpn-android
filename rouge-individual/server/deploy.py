"""Explicit administrator operation; do not publish personal identities until Xray is verified."""
import argparse, fcntl, json, os, re, subprocess, tempfile, time
from pathlib import Path
from registry import connect
from activation import schema
from xray_sync import candidate
from stats import collect

STATS_TAG = 'rouge-stats-in'
GENERATION = re.compile(r'[0-9a-f]{32}\Z')

def atomic(path, data, st):
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), st.st_mode & 0o777)
            os.fchown(f.fileno(), st.st_uid, st.st_gid)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)

def one_config_argument(argv, cwd):
    """Support only a single explicit -config/-c file; refuse directories, defaults or overrides."""
    args = list(argv[1:])
    if args and args[0] == 'run':
        args.pop(0)
    if len(args) == 2 and args[0] in ('-c', '-config', '--config'):
        value = args[1]
    elif len(args) == 1 and any(args[0].startswith(flag + '=') for flag in ('-c', '-config', '--config')):
        value = args[0].split('=', 1)[1]
    else:
        raise RuntimeError('Xray must use exactly one explicit config file')
    if not value:
        raise RuntimeError('Xray config argument is empty')
    return (Path(cwd) / value).resolve(strict=True)

def service_state():
    out = subprocess.check_output(
        ['systemctl', 'show', 'xray', '--property=ActiveState,SubState,MainPID,InvocationID'],
        text=True, timeout=10)
    props = dict(line.split('=', 1) for line in out.splitlines() if '=' in line)
    return props

def inspect_process(path, binary, state):
    generation = state.get('InvocationID', '')
    pid = int(state.get('MainPID', '0'))
    if state.get('ActiveState') != 'active' or state.get('SubState') != 'running' or pid <= 0 or not GENERATION.fullmatch(generation) or generation == '0' * 32:
        raise RuntimeError('Xray has no verified running service generation')
    proc = Path('/proc') / str(pid)
    if (proc / 'exe').resolve(strict=True) != Path(binary).resolve(strict=True):
        raise RuntimeError('Unexpected Xray executable')
    raw = (proc / 'cmdline').read_bytes().split(b'\0')
    argv = [os.fsdecode(arg) for arg in raw if arg]
    if not argv or one_config_argument(argv, (proc / 'cwd').resolve(strict=True)) != path.resolve(strict=True):
        raise RuntimeError('Running Xray uses a different config file')
    return generation

def verify_running(path, binary, expected, before):
    state = service_state()
    generation = inspect_process(path, binary, state)
    if generation == before:
        raise RuntimeError('Xray restart did not create a new service generation')
    if path.read_bytes() != expected:
        raise RuntimeError('Xray config changed during deployment')
    config = json.loads(expected)
    if any(i.get('tag') == STATS_TAG for i in config.get('inbounds', [])):
        raw = subprocess.check_output([binary, 'api', 'statsquery', '--server=127.0.0.1:10085',
                                       '-pattern', 'user>>>rouge-rv-'], timeout=10)
        if not isinstance(json.loads(raw), dict):
            raise RuntimeError('Xray stats API did not return JSON')
    if service_state() != state or path.read_bytes() != expected:
        raise RuntimeError('Xray changed during readiness check')
    return generation

def wait_for_running(path, binary, expected, before, *, timeout=20):
    """Type=simple may report running before exec; wait for the full strict check."""
    deadline = time.monotonic() + timeout
    while True:
        if path.read_bytes() != expected:
            raise RuntimeError('Xray config changed during deployment')
        try:
            return verify_running(path, binary, expected, before)
        except (RuntimeError, OSError, subprocess.SubprocessError, ValueError) as error:
            # Never accept a mismatched process, config, generation or API. A
            # transient failure while systemd is starting the service is retried.
            if path.read_bytes() != expected:
                raise RuntimeError('Xray config changed during deployment') from error
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('Xray did not become ready after restart') from error
            time.sleep(min(.25,remaining))

def apply(db, path, tag, validate, restart_and_verify, *, adopt_untagged=False):
    schema(db)
    db.commit()
    db.execute('BEGIN IMMEDIATE')
    attempted = False
    gated = False
    try:
        old = path.read_bytes()
        st = path.stat()
        rows = list(db.execute('SELECT * FROM users ORDER BY id'))
        new = json.dumps(candidate(json.loads(old), rows, tag, adopt_untagged=adopt_untagged), indent=2).encode() + b'\n'
        with tempfile.TemporaryDirectory() as d:
            test = Path(d) / 'config.json'
            test.write_bytes(new)
            validate(test)
        # Commit a closed gate before any live change. A crash or killed deploy must
        # not leave old confirmation rows accessible while the actual config is uncertain.
        db.execute('DELETE FROM deployment_gate')
        db.execute('DELETE FROM deployed')
        db.commit()
        gated = True
        db.execute('BEGIN IMMEDIATE')
        if list(map(tuple, db.execute('SELECT * FROM users ORDER BY id'))) != list(map(tuple, rows)):
            raise RuntimeError('Registry changed during deployment; retry')
        if path.read_bytes() != old:
            raise RuntimeError('Config changed during validation; retry')
        if json.loads(old) != json.loads(new):
            backup = path.with_name(path.name + '.rouge-backup-' + str(time.time_ns()))
            atomic(backup, old, st)
            attempted = True
            atomic(path, new, st)
        else:
            # Even identical files need a new, verified process: the running process
            # might have loaded earlier bytes before this operation.
            new = old
        attempted = True
        generation = restart_and_verify(new)
        if not isinstance(generation, str) or not GENERATION.fullmatch(generation) or generation == '0' * 32:
            raise RuntimeError('Xray verification did not return a valid generation')
        if path.read_bytes() != new:
            raise RuntimeError('Config changed after verification')
        db.executemany('INSERT INTO deployed(user_id,vpn_uuid) VALUES (?,?)',
                       [(r['id'], r['vpn_uuid']) for r in rows if r['revoked'] is None])
        db.execute('INSERT INTO deployment_gate(singleton,generation) VALUES (1,?)', (generation,))
        db.commit()
    except BaseException:
        db.rollback()
        if gated and attempted:
            # Keep issuance closed even after successful rollback: a subsequent
            # verified deploy is required. Never overwrite an unexpected external edit.
            if path.read_bytes() not in (old, new):
                raise RuntimeError('Unexpected config edit; manual recovery required')
            try:
                if path.read_bytes() != old:
                    atomic(path, old, st)
                rollback_generation = restart_and_verify(old)
                if not isinstance(rollback_generation, str) or not GENERATION.fullmatch(rollback_generation) or rollback_generation == '0' * 32:
                    raise RuntimeError('Rollback verification failed')
            except BaseException as recovery:
                raise RuntimeError('Deployment and rollback verification failed; issuance remains closed') from recovery
        raise

def main():
    p = argparse.ArgumentParser()
    p.add_argument('--db', required=True)
    p.add_argument('--config', required=True)
    p.add_argument('--tag', required=True)
    p.add_argument('--adopt-untagged', action='store_true')
    p.add_argument('--xray', default='/usr/local/bin/xray')
    a = p.parse_args()
    path = Path(a.config).resolve(strict=True)
    binary = str(Path(a.xray).resolve(strict=True))
    def validate(candidate_path):
        subprocess.run([binary, 'run', '-test', '-config', str(candidate_path)],
                       check=True, timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    def restart(expected):
        before = service_state().get('InvocationID', '')
        subprocess.run(['systemctl', 'restart', 'xray'], check=True, timeout=30)
        return wait_for_running(path, binary, expected, before)
    with open(a.db + '.deploy.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # Refuse to restart an unrelated service or a multi-file configuration.
        # If readiness cannot be established, invalidate only personal issuance.
        try:
            inspect_process(path, binary, service_state())
        except Exception:
            with connect(a.db) as db:
                schema(db)
                db.execute('DELETE FROM deployment_gate')
            raise
        current = json.loads(path.read_text())
        if any(i.get('tag') == STATS_TAG for i in current.get('inbounds', [])):
            collect(argparse.Namespace(db=a.db, xray=binary, endpoint='127.0.0.1:10085'))
        with connect(a.db) as db:
            apply(db, path, a.tag, validate, restart, adopt_untagged=a.adopt_untagged)

if __name__ == '__main__':
    main()
