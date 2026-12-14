"""Black-box CLI tests. Only the Rust binary and Python stdlib are required."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import tempfile
from threading import Thread

BIN = Path(__file__).resolve().parents[1] / 'target' / os.environ.get('TUNLESS_TEST_PROFILE', 'release') / ('tunless.exe' if os.name == 'nt' else 'tunless')
LO = "127.0.0.1"


class Lab:
    def __init__(self, root):
        self.root = Path(root)
        self.config = self.root / 'config.yaml'
        self.env = {k: os.environ[k] for k in ('PATH', 'SystemRoot', 'WINDIR') if k in os.environ}
        self.env.update(dict.fromkeys(['HOME', 'USERPROFILE', 'LOCALAPPDATA', 'TMPDIR', 'TEMP', 'TMP'], root))

    def cmd(self, *args):
        return [BIN, '--config', self.config, *map(str, args)]

    def run(self, *args, ok=True, data=b''):
        proc = sp.run(self.cmd(*args), env=self.env, input=data, capture_output=True, timeout=12)
        assert (proc.returncode == 0) == ok, (args, proc.stdout, proc.stderr)
        return proc.stdout

    def info(self, *args):
        return json.loads(self.run(*args, '--json'))

    def status(self):
        return self.info('status')

    def write(self, text):
        self.config.write_text(text, encoding='utf8')
        self.config.chmod(0o600)


@contextmanager
def isolated():
    with tempfile.TemporaryDirectory(dir=None if os.name == 'nt' else '/tmp') as path:
        lab = Lab(path)
        try:
            yield lab
        finally:
            if lab.config.exists():
                lab.run('stop')
            assert not (lab.root / '.ssh').exists()


def main():
    with isolated() as lab:
        invalid = json.loads(lab.run('doctor', '--json', ok=False))
        assert invalid['checks'][0]['code'] == 'invalid_config'
        assert b'--watch' in lab.run('status', '--help')
        assert b'--via' not in lab.run('status', '--help')
        lab.run('status', '--via', 'lab', ok=False)
        lab.run('tray', '--self-test')
        flags = '--protocol anyconnect --no-start --skip-login --non-interactive --listen 0'.split()
        lab.run('setup', 'vpn.example.invalid', '--name', 'campus', *flags)
        lab.run('add', 'lab.example.invalid', '--name', 'lab', *flags)
        assert len(lab.info('config', 'show')) == 2
        before = lab.config.read_bytes()
        lab.run('profile', 'add', 'lab', '--server', 'other.invalid', *flags, ok=False)
        lab.run('config', 'set', 'lab.listen', '0.0.0.0:8888', ok=False)
        assert lab.config.read_bytes() == before
        lab.run('profile', 'remove', 'lab', '--yes')
        lab.write(lab.config.read_text() + '\npolicies:\n  local:\n    rules:\n      - cidr: 127.0.0.0/8\n        via: direct\n')
        lab.run('start')
        lab.run('start')
        assert lab.info('doctor')['ok']
        table = sp.check_output([BIN, 'status', '--config', lab.config, '--text'], env=lab.env)
        for label in (b'uptime', b'running', b'PROFILE', b'IN STATE', b'MIXED PROXIES', b'0 B'):
            assert label in table
        assert b'"' not in table and b'{' not in table
        assert b'B/s)' in lab.run('status', '--watch', '--count', 2, '--interval', '250ms')
        for args, stage, code in [(('--ssh', 'unknown'), 'ssh', 'unknown_ssh'),
                                  (('--forward', 'none'), 'forward', 'unknown_forward'),
                                  (('--policy', 'missing', LO, 1), 'route', 'route'),
                                  (('--via', 'campus', LO, 1), 'vpn', 'login_required')]:
            report = json.loads(lab.run('doctor', '--json', *args, ok=False))
            failure = report['checks'][-1]
            assert not report['ok'] and failure['state'] == 'failed'
            assert (failure['stage'], failure['code']) == (stage, code), report
            assert failure['advice']
        assert b'Sign in with tunless login' in lab.run('status', '--text')
        assert b'[failed] vpn:' in lab.run('doctor', '--via', 'campus', LO, 1, ok=False)
        with socket.socket() as probe:
            probe.bind((LO, 0))
            port = probe.getsockname()[1]
            report = json.loads(lab.run('doctor', '--json', '--via', 'direct', LO, port, ok=False))
            assert report['checks'][-1]['stage'] == 'target_tcp'
            probe.listen()
            report = lab.info('doctor', '--policy', 'local', LO, port)
            assert report['source'] == 'running_daemon' and report['ok']
            assert [v['stage'] for v in report['checks']] == ['config','daemon','route','dns','vpn','target_tcp']
            assert report['route']['match'] == '127.0.0.0/8'
            assert b'Route: via=direct' in lab.run('doctor', '--via', 'direct', LO, port)
        assert not lab.status()['config_stale']
        assert lab.status()['implementation'] == 'rust'
        lab.run('disconnect', 'campus')
        assert lab.status()['profiles']['campus'] == 'disconnected'
        lab.run('tcping', '--count', 1, LO, 1, ok=False)
        lab.run('remove', 'campus', '--yes', ok=False)
        with socket.socket() as listener:
            listener.bind((LO, 0))
            listener.listen()

            def server():
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(5)
                    conn.sendall(conn.makefile("rb").read()[::-1])

            t = Thread(target=server, daemon=True)
            t.start()
            msg = bytes(range(256)) * 2049
            result = lab.run('proxy-command', '--policy', 'local', LO, listener.getsockname()[1], data=msg)
            assert result == msg[::-1], len(result)
            t.join(2)
        lab.run('config', 'set', 'campus.listen', 10999)
        assert lab.status()['config_stale']
        assert b'Warning [config_stale]' in lab.run('status', '--text')
        assert lab.info('profile', 'show', 'campus')['config_stale']
        lab.run('config', 'set', 'campus.listen', 0)
        lab.run('restart')
        samples = lab.run('status', '--watch', '--json', '--count', 2, '--interval', '250ms')
        assert [json.loads(v)['profiles']['campus'] for v in samples.splitlines()] == ['idle', 'idle']
        lab.run('logout', '--via', 'campus')
        assert b'disconnected' in lab.run('logs')
        lab.run('stop')
        lab.run('status', ok=False)
        lab.run('doctor', ok=False)
        lab.run('remove', 'campus', '--yes')
        assert lab.info('profile', 'list') == []
    print('CLI, IPC, binary half-close, policy, watch, stale config, restart and cleanup passed')


if __name__ == '__main__':
    main()
