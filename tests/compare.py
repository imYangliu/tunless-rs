"""Same SSH workload, each implementation supplies both CLI and daemon."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess as sp
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
RUST = ROOT / 'target/release/tunless'
DEFAULT_GO = ROOT.parent / 'tunless/build/bin/tunless'


@contextlib.contextmanager
def serve(binary, meta, name):
    path = meta['root'] / (name + '.yaml')
    socket = meta['root'] / (name + '.sock')
    path.write_text(f"""socket: "{socket}"
profiles:
  test:
    protocol: anyconnect
    server: "{meta['url']}"
    cookie_env: TUNLESS_TEST_SESSION
    insecure: true
""")
    env = dict(meta['env'], TUNLESS_TEST_SESSION='fixture-only')
    proc = sp.Popen([binary, 'serve', '--config', path], stdin=sp.DEVNULL,
                    stdout=sp.DEVNULL, env=env)
    try:
        for _ in range(400):
            if socket.exists():
                break
            if proc.poll() is not None:
                raise RuntimeError(f'{name} exited')
            time.sleep(.01)
        else:
            raise TimeoutError('service readiness')
        yield [binary, 'proxy-command', '--config', path, '--via', 'test', '10.20.0.1', '2222']
    finally:
        proc.terminate()
        try:
            proc.wait(4)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('fixtures', type=Path, help='experiments/ssh-tunnel directory from 7582162')
    parser.add_argument('--go-bin', type=Path, default=DEFAULT_GO, help='path to Go tunless binary')
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--drop-one', action='store_true')
    args = parser.parse_args()
    sys.path.insert(0, str(args.fixtures.resolve()))
    from bench import lab, timeout, BIN
    BIN.mkdir(exist_ok=True, parents=True)
    for target in ('ssh-probe', 'gateway'):
        sp.run(['go', 'build', '-trimpath', '-o', BIN / target, '.'],
               cwd=args.fixtures / target, check=True)
    rng = random.Random(39)
    for link, count, mib in [('local', 9, 32), ('shaped', 6, 8), ('fast', 7, 12)]:
        if args.smoke:
            count, mib = 1, 1
        with lab(link, args.drop_one) as m, contextlib.ExitStack() as stack:
            servers = {k: stack.enter_context(serve(b, m, k)) for k, b in [('go', args.go_bin), ('rust', RUST)]}
            rows = []
            for i in range(-1, count):
                order = list(servers)
                rng.shuffle(order)
                for name in order:
                    cmd = [BIN / 'ssh-probe', m['ssh'], *servers[name]]
                    env = dict(m['env'], OCH_LAB_BULK=str(mib if i >= 0 else 1),
                               OCH_LAB_ORDER='UD' if i % 2 == 0 else 'DU')
                    result = sp.run(cmd, env=env, check=True, stdout=sp.PIPE, timeout=32)
                    row = json.loads(result.stdout)
                    with timeout(5):
                        wire = json.loads(m['gw'].stdout.readline())
                    assert wire['omitted'] == int(args.drop_one)
                    assert wire['payload'] - wire['overlap'] >= ((mib if i >= 0 else 1) + 2) << 20
                    if i >= 0:
                        row.update(backend=name, link=link, trial=i, mib=mib, wire=wire)
                        rows.append(row)
                        print(json.dumps(row), flush=True)
            assert len({r['wire']['cipher'] for r in rows}) == 1
            for key in ('U_mbps', 'D_mbps', 'auth_ms'):
                print(link, key, {n: round(statistics.median(r[key] for r in rows
                       if r['backend'] == n), 2) for n in servers}, file=sys.stderr)


if __name__ == '__main__':
    main()
