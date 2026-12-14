"""Run with asyncssh in an isolated Python environment."""
import asyncio
import asyncssh
import os
from smoke import LO, isolated


class Server(asyncssh.SSHServer):
    sessions = 0

    def begin_auth(self, username):
        assert username == 'fixture'
        return True

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        return key == self.key

    def auth_completed(self):
        Server.sessions += 1

    def connection_requested(self, host, port, *unused):
        return host == LO and port == self.target

    def server_requested(self, host, port):
        return host == LO


async def echo(r, w):
    try:
        while block := await r.read(8192):
            w.write(block)
            await w.drain()
    finally:
        w.close()


async def main():
    host, user = [asyncssh.generate_private_key('ssh-ed25519') for _ in range(2)]
    Server.key = user.convert_to_public()
    async with await asyncio.start_server(echo, LO, 0) as target, await asyncssh.create_server(
            Server, LO, 0, server_host_keys=[host]) as server:
        Server.target = port = target.sockets[0].getsockname()[1]
        with isolated() as lab:
            identity = lab.root / 'identity'
            known = lab.root / 'hosts'
            user.write_private_key(identity)
            lab.write(f"""ssh:
  loop:
    address: {LO}:{server.get_port()}
    username: fixture
    identity_file: '{identity}'
    known_hosts_file: '{known}'
forwards:
  first: {{ssh: loop, direction: local, listen: "0", target: "{port}"}}
  second: {{ssh: loop, direction: remote, listen: "0", target: "{port}"}}
""")
            prefix = f'[{LO}]:{server.get_port()} '.encode()
            known.write_bytes(prefix + user.export_public_key())
            await asyncio.to_thread(lab.run, 'doctor', '--ssh', 'loop', ok=False)
            assert Server.sessions == 0
            known.write_bytes(prefix + host.export_public_key())
            await asyncio.to_thread(lab.run, 'doctor', '--ssh', 'loop', port)
            await asyncio.to_thread(lab.run, 'doctor', '--forward', 'second')
            old = Server.sessions
            proc = await asyncio.create_subprocess_exec(
                *lab.cmd('forward', 'first', 'second'), env=lab.env, stderr=asyncio.subprocess.PIPE)
            try:
                seen = set()
                for _ in range(2):
                    line = (await asyncio.wait_for(proc.stderr.readline(), 8)).decode().strip()
                    assert line.startswith(('remote ', 'local ')), line
                    seen.add(line.split()[0])
                    r, w = await asyncio.open_connection(LO, int(line.split(':')[-1]))
                    data = os.urandom(256123)
                    w.write(data)
                    await w.drain()
                    assert await asyncio.wait_for(r.readexactly(len(data)), 6) == data
                    w.close()
                    await w.wait_closed()
                assert seen == {'local', 'remote'} and Server.sessions == old + 1
            finally:
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()
    print('SSH host key rejection, diagnostics and shared bidirectional forwarding passed')


if __name__ == '__main__':
    asyncio.run(main())
