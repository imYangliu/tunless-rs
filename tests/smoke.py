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
