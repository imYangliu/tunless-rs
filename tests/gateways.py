"""Real loopback TLS endpoints. No external DNS, browser, credentials or route changes."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess as sp
import threading
import time
import zlib
from smoke import LO, isolated

IP = socket.inet_aton("10.0.0.1")
VIP = socket.inet_aton("10.0.0.2")


def size(n):
    return struct.pack('!H', n)


def block(b):
    return size(len(b)) + b


def checksum(b):
    total = sum(v for v, in struct.iter_unpack('!H', b))
    while total >> 16:
        total = (total >> 16) + (total & 65535)
    return size(total ^ 65535)


def reflect(b):
    assert b[0] == 0x45 and b[12:16] == VIP
    ip, data = bytearray(b[:20]), bytearray(b[20:])
    ip[12:] = b[16:20] + VIP
    if ip[9] == 1:
        assert data[0] == 8 and checksum(data) == bytes(2)
        data[:4] = bytes(4)
        data[2:4] = checksum(data)
    else:
        assert ip[9] == 17
        if data[2:4] == size(53):
            q = data[8:]
            assert b'\x04host\x04test\x00' in q
            data[8:] = (q[:2] + bytes.fromhex("81800001000100000000") + q[12:] +
                        bytes.fromhex('c00c00010001000000050004') + IP)
        data[:4] = data[2:4] + data[:2]
        data[4:8] = size(len(data)) + bytes(2)
    ip[2:4] = size(20 + len(data))
    ip[10:12] = bytes(2)
    ip[10:12] = checksum(ip)
    return ip + data


class Gateway(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, body, cookie=False):
        if isinstance(body, dict):
            body = json.dumps(dict(code=0, data=body)).encode()
        self.send_response(200)
        if cookie:
            self.send_header("Set-Cookie", "sid=fixture; Secure; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if 'manifest' in self.path:
            self.reply(dict(capacities={}))
        elif 'authConfig' in self.path:
            if 'sid=fixture' in self.headers.get('Cookie', ''):
                self.reply({'isLogin': 1})
            else:
                self.reply(dict(isLogin=0, pubKey=self.server.modulus, pubKeyExp='65537',
                                antiReplayRand='random', authServerInfoList=[
                                    dict(authType='auth/psw', loginDomain='test'),
                                    dict(authType='auth/cas', loginDomain='sso',
                                         loginUrl='/passport/v1/public/casLogin?sfDomain=sso')]))
        elif self.path == '/passport/v1/auth/cas?sfDomain=sso&ticket=fixture':
            self.send_response(302)
            self.send_header('Location', '/portal/shortcut.html?data=%7B%22ticket%22%3A%22temporary%22%7D')
            self.end_headers()
        elif 'authCheck' in self.path:
            assert self.server.reported
            self.reply({}, cookie=True)
        elif 'onlineInfo' in self.path:
            assert self.headers['Cookie'] == 'sid=fixture'
            self.reply(dict(username='tester'))
        else:
            self.send_error(404)

    def do_POST(self):
        buf = self.rfile.read(int(self.headers['Content-Length']))
        if self.path in ('/redirect', '/loop', '/downgrade'):
            self.send_response(307)
            self.send_header('Set-Cookie', 'portal=never-forward; Secure; Path=/')
            self.send_header('Location', {'/redirect': self.server.destination+'/form',
                                           '/loop': '/loop', '/downgrade': 'http://127.0.0.1/'}[self.path])
            self.end_headers()
        elif self.path == '/form':
            assert 'portal' not in self.headers.get('Cookie', '')
            self.reply(b'<config-auth><opaque><id>abc</id></opaque><auth><form action="/primary">'
                       b'<select name="group_list"><option value="alpha"/><option value="beta"/></select>'
                       b'<input name="username"/><input name="password" type="password"/>'
                       b'<input type="hidden" name="flow" value="one"/></form></auth></config-auth>')
        elif self.path == '/primary':
            assert b'<group-select>alpha</group-select>' in buf
            assert b'<opaque><id>abc</id></opaque>' in buf and b'<flow>one</flow>' in buf
            assert b'<password>test&amp;only</password>' in buf
            self.reply(b'<config-auth><auth><form action="/otp">'
                       b'<input name="secondary_password" type="password"/></form></auth></config-auth>')
        elif self.path == '/otp':
            assert b'<opaque><id>abc</id></opaque>' in buf
            assert b'<secondary_password>123456</secondary_password>' in buf and b'test&amp;' not in buf
            self.reply(b'<config-auth><session-token>fixture</session-token></config-auth>')
        elif self.path == '/':
            if b'auth-reply' in buf:
                assert b'<password>test&amp;only</password>' in buf
                self.reply(b'<config-auth><session-token>fixture</session-token></config-auth>')
            else:
                self.reply(b'<config-auth><auth><form/></auth></config-auth>')
        elif '/auth/psw' in self.path:
            v = json.loads(buf)
            assert v['username'] == 'tester@test' and len(v['password']) == 512
            self.reply(dict(ticket='temporary'))
        elif 'reportEnv' in self.path:
            assert json.loads(buf)['ticket'] == 'temporary'
            assert len(self.headers['X-Request-Sig']) == 64
            self.server.reported = True
            self.reply({})
        elif 'clientResource' in self.path:
            node = dict(id='g', addressInfo=[dict(address=f"{LO}:{self.server.node}", type="wan")])
            groups = dict(majorNodeGroup=dict(id='g'), nodeGroupList=[node])
            app = dict(id='a', addrPretend=False, nodeGroupID='g', accessModel='L3VPN', addressList=[
                dict(protocol="tcp", host="host.test", port="22-80", ip=["10.0.0.1"]),
                dict(protocol="udp", host="10.0.0.1", port="1-65535"),
                dict(protocol="icmp", host="10.0.0.1", port="1-65535")])
            broad = dict(id='broad', nodeGroupID='g', accessModel='L3VPN', addrPretend=True,
                         addressList=[dict(protocol="tcp", host="*.test", port="22")])
            self.reply(dict(appList=dict(data=dict(config=dict(nodeGroupConf=groups),
                                                    appInfo=[dict(apps=[broad, app])]))))
        else:
            self.send_error(404)

    def do_CONNECT(self):
        assert self.headers['Cookie'] == 'webvpn=fixture'
        self.send_response(200)
        for k, v in [('Address', '10.0.0.2'), ('DNS', '10.0.0.1'), ('MTU', '1400')]:
            self.send_header('X-CSTP-' + k, v)
        mode = getattr(self.server, "mode", "")
        if mode == 'deflate':
            assert "deflate" in self.headers["X-CSTP-Accept-Encoding"]
            self.send_header("X-CSTP-Content-Encoding", "deflate")
            enc, dec = zlib.compressobj(wbits=-12), zlib.decompressobj(wbits=-12)
            up = down = 1
        if mode in ('blocked', 'dtls'):
            secret = bytes.fromhex(self.headers['X-DTLS-Master-Secret'])
            assert len(secret) == 48 and "ECDHE-RSA-AES128-GCM-SHA256" in self.headers["X-DTLS12-CipherSuite"]
            self.send_header('X-DTLS-Session-ID', '42'*32)
            self.send_header('X-DTLS12-CipherSuite', 'ECDHE-RSA-AES128-GCM-SHA256')
            self.send_header('X-DTLS-Port', str(self.server.udp_port))
            self.send_header('X-DTLS-MTU', '1350')
            self.send_header('X-DTLS-DPD', '1')
            if mode == 'dtls':
                self.server.peer.stdin.write(secret)
                self.server.peer.stdin.flush()
        self.end_headers()
        self.server.connected += 1
        self.server.active = self.connection
        self.wfile.write(b'STF\x01\0\0\x03\0')
        while True:
            try:
                h = self.rfile.read(8)
            except (ConnectionError, ssl.SSLEOFError):
                return
            if not h:
                return
            assert h[:4] == b'STF\x01'
            data = self.rfile.read(int.from_bytes(h[4:6], 'big'))
            if h[6] == 4:
                self.server.dpd.set()
            if mode and h[6] in (0, 8):
                self.server.frames.append(h[6])
            if h[6] == 8:
                packet = dec.decompress(data[:-4], 1401)
                up = zlib.adler32(packet, up)
                assert data[-4:] == struct.pack('!I', up)
                reflected = reflect(packet)
                down = zlib.adler32(reflected, down)
                payload = enc.compress(reflected) + enc.flush(zlib.Z_SYNC_FLUSH) + struct.pack('!I', down)
                self.wfile.write(b'STF\x01' + size(len(payload)) + b'\x08\x00' + payload)
            if h[6] == 0:
                data = reflect(data)
                self.wfile.write(b'STF\x01' + size(len(data)) + bytes(2) + data)


class Node(socketserver.StreamRequestHandler):
    def handle(self):
        read, write = self.rfile.read, self.wfile.write

        def field():
            return read(int.from_bytes(read(2), 'big'))

        head = read(5)
        login = json.loads(field())
        assert login['sid'] == 'fixture'
        dest = read(4)
        if head == bytes.fromhex('0501815303'):
            if login['appId'] == 'broad':
                assert 'destIP' not in login and login['destAddr'] == 'other.test:22'
                assert dest[3] == 3 and read(read(1)[0]) == b'other.test'
            else:
                assert dest[3] == 1 and read(4) == IP and login['appId'] == 'a'
                assert login['destIP'] == '10.0.0.1'
            read(2)
            write(bytes.fromhex('05815300') + block(b'{"code":0}') + bytes.fromhex('05000001') + bytes(6))
            while chunk := self.rfile.read1(65536):
                write(chunk)
            return
        read(6)
        assert head == bytes.fromhex('0501d05300')
        write(bytes.fromhex('05d05300000005000001') + VIP + bytes(2))
        while h := read(2):
            if h == b'\x05\x13':
                request = json.loads(field())
                assert request['appId'] == 'a'
                data = dict(conntrackHash=request['conntrackHash'], connectToken='test')
                write(b'\x05\x93\0' + block(json.dumps(dict(code=0, data=data)).encode()))
            elif h == b'\x05\x14':
                assert read(read(1)[0]) == b'test' and read(3) == b'\0\0\x01'
                write(b'\x05\x94' + block(reflect(field())))
            else:
                assert h == b'\x05\x15' and field() == b''


@contextmanager
def gateways(root):
    cert, key = root / 'cert.pem', root / 'key.pem'
    sp.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-addext', 'basicConstraints=critical,CA:TRUE', '-subj', '/CN=lab', '-keyout', key, '-out', cert], stderr=sp.DEVNULL, check=True)
    ca = root / 'ca.pem'
    cakey = root / 'ca-key.pem'
    cert.rename(ca)
    key.rename(cakey)
    csr = root / 'host.csr'
    ext = root / 'host.ext'
    ext.write_text('subjectAltName=DNS:gateway.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    sp.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=gateway.test',
            '-keyout', key, '-out', csr], stderr=sp.DEVNULL, check=True)
    sp.run(['openssl', 'x509', '-req', '-in', csr, '-CA', ca, '-CAkey', cakey, '-CAcreateserial',
            '-extfile', ext, '-days', '1', '-out', cert], stderr=sp.DEVNULL, check=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    with socketserver.ThreadingTCPServer((LO, 0), Node) as node, ThreadingHTTPServer((LO, 0), Gateway) as web:
        web.modulus = sp.check_output(['openssl', 'x509', '-in', cert, '-noout', '-modulus']).decode().strip().split('=')[1]
        web.node = node.server_address[1]
        web.connected, web.reported, web.dpd = 0, False, threading.Event()
        for srv in node, web:
            srv.daemon_threads = True
            srv.socket = tls.wrap_socket(srv.socket, server_side=True)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            yield web
        finally:
            web.shutdown()
            node.shutdown()


def proxy(lab, name):
    addr = (LO, int(lab.status()['listeners'][name].split(':')[-1]))
    with socket.create_connection(addr, timeout=4) as ctrl, socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.settimeout(4)
        ctrl.sendall(b'\5\1\0')
        assert ctrl.recv(2) == b'\5\0'
        ctrl.sendall(b'\5\3\0\1' + bytes(6))
        reply = ctrl.makefile('rb').read(10)
        assert reply[:4] == b'\5\0\0\1'
        packet = b'\0\0\0\1' + IP + size(1234) + b'\x01hello\x00'
        for i in range(3):
            udp.sendto(packet + bytes([i]), (LO, int.from_bytes(reply[8:], 'big')))
            assert udp.recv(100) == packet + bytes([i])
    if name == 'sdp':
        for mode in ('socks', 'connect', 'http'):
            with socket.create_connection(addr, timeout=4) as s:
                f = s.makefile('rb')
                if mode == 'socks':
                    s.sendall(b'\5\1\0\5\1\0\3\11host.test\0\26')
                    assert f.read(12)[:4] == b'\5\0\5\0'
                elif mode == 'connect':
                    s.sendall(b'CONNECT host.test:22 HTTP/1.1\r\n\r\n')
                    assert f.readline().startswith(b'HTTP/1.1 200') and f.readline() == b'\r\n'
                else:
                    s.sendall(b'GET http://host.test/p HTTP/1.1\r\nProxy-Authorization: remove\r\n\r\n')
                    assert [f.readline() for _ in range(4)] == [
                        b'GET /p HTTP/1.1\r\n', b'Host: host.test\r\n', b'Connection: close\r\n', b'\r\n']
                s.sendall(b'binary\0')
                assert f.read(7) == b'binary\0'


def prompt(lab):
    import os
    import pty
    import select
    import signal
    import termios
    for cancel in (True, False):
        master, slave = pty.openpty()
        before = termios.tcgetattr(slave)
        proc = sp.Popen(lab.cmd('login', '--via', 'ac', '--fresh'), env=lab.env, stdin=slave,
                        stdout=slave, stderr=slave, start_new_session=True)
        try:
            output = b''
            while b'VPN password:' not in output:
                assert select.select([master], [], [], 5)[0], output
                output += os.read(master, 4096)
            assert not termios.tcgetattr(slave)[3] & termios.ECHO
            if cancel:
                proc.send_signal(signal.SIGINT)
            else:
                os.write(master, b'test&only\r')
            assert proc.wait(5) == int(cancel)
            assert termios.tcgetattr(slave)[3] & termios.ECHO == before[3] & termios.ECHO
            while select.select([master], [], [], 0)[0]:
                output += os.read(master, 4096)
            assert b'test&only' not in output
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
            os.close(slave)


def transport_checks(lab, web, url):
    import shlex
    peer = lab.root / "dtls-peer"
    cmd = ['cc', '-Wall', '-Wextra', '-Werror', str(Path(__file__).with_name('dtls_peer.c')), '-o', str(peer)]
    cmd += shlex.split(sp.check_output(['pkg-config', '--cflags', '--libs', 'openssl'], text=True))
    sp.run(cmd, check=True)
    lab.write(f"""profiles:
  tunnel:
    protocol: anyconnect
    server: {url}
    cookie_env: COOKIE_FIXTURE
""")
    lab.env["COOKIE_FIXTURE"] = "fixture"
    lab.run("start")
    for mode in ("deflate", "blocked", "dtls"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.bind((LO, 0))
            udp.settimeout(3)
            web.mode = mode
            web.udp_port = udp.getsockname()[1]
            web.frames = []
            if mode == 'dtls':
                udp.setblocking(True)
                with sp.Popen([peer, str(udp.fileno())], pass_fds=(udp.fileno(),),
                              stdin=sp.PIPE, stdout=sp.PIPE, env=lab.env) as proc:
                    try:
                        web.peer = proc
                        lab.run("connect", "tunnel")
                        import select
                        ping = sp.Popen(lab.cmd("ping", "--count", 1, "10.0.0.1"),
                                        stdout=sp.PIPE, env=lab.env)
                        try:
                            assert select.select([proc.stdout], [], [], 3)[0], web.frames
                            header = proc.stdout.read(2)
                            assert len(header) == 2, (web.frames, proc.poll())
                            packet = proc.stdout.read(int.from_bytes(header, 'big'))
                            proc.stdin.write(block(reflect(packet)))
                            proc.stdin.flush()
                            assert ping.wait(4) == 0
                            assert proc.wait(4) == 0
                            assert not web.frames, web.frames
                            # Keep UDP bound but stop answering DPD. No new CSTP login.
                            connections = web.connected
                            time.sleep(3.4)
                            lab.run("ping", "--count", 1, "10.0.0.1")
                            assert web.frames == [0] and web.connected == connections
                        finally:
                            if ping.poll() is None:
                                ping.kill()
                                ping.wait()
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                            proc.wait()
            else:
                lab.run("connect", "tunnel")
                if mode == "blocked":
                    assert udp.recv(2048)[0] == 22  # ClientHello, no reply
                lab.run("ping", "--count", 2, "--interval", "50ms", "host.test")
                assert len(web.frames) >= 3
                assert set(web.frames) == {8 if mode == "deflate" else 0}, web.frames
            lab.run("disconnect", "tunnel")
    web.mode = ""
    lab.run('stop')
    del lab.env["COOKIE_FIXTURE"]


def form_checks(lab, web, url):
    import os
    import pty
    import select
    with ThreadingHTTPServer((LO, 0), Gateway) as portal:
        portal.socket = web.socket.context.wrap_socket(portal.socket, server_side=True)
        portal.destination = url
        threading.Thread(target=portal.serve_forever, daemon=True).start()
        try:
            source = f"https://{LO}:{portal.server_port}"
            lab.write(f"""profiles:
  forms:
    protocol: anyconnect
    server: {source}/redirect
    auth_group: alpha
    username: tester
    password_env: FIXTURE_ONLY
    auth_state_file: auto
""")
            info = lab.info("auth-info", "--server", source+"/redirect", "--protocol", "anyconnect")
            assert info["server"] == url+"/form" and info["groups"] == ["alpha", "beta"]
            for path in ("/loop", "/downgrade"):
                lab.run("auth-info", "--server", source+path, "--protocol", "anyconnect", ok=False)
            proc = sp.run(lab.cmd("login", "--non-interactive"), input=b"", env=lab.env,
                          capture_output=True, timeout=5)
            assert proc.returncode and b"challenge" in proc.stderr, proc.stderr
            lab.run('start')
            report = json.loads(lab.run('doctor', '--via', 'forms', LO, 22, '--json', ok=False))
            assert report['checks'][-1]['code'] == 'challenge', report
            assert lab.status()['profiles']['forms'] == 'login_required'
            master, slave = pty.openpty()
            with sp.Popen(lab.cmd("login", "--fresh"), env=lab.env, stdin=slave, stdout=slave,
                          stderr=slave, start_new_session=True) as proc:
                try:
                    output = b""
                    while b"VPN secondary_password:" not in output:
                        assert select.select([master], [], [], 5)[0], output
                        output += os.read(master, 4096)
                    os.write(master, b"123456\r")
                    assert proc.wait(5) == 0
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    os.close(master)
                    os.close(slave)
            assert lab.status()["profiles"]["forms"] == "ready"
            lab.run("stop")
            before = web.connected
            lab.run("login", "--non-interactive")
            assert web.connected == before+1
        finally:
            portal.shutdown()
    lab.run("logout")



def main():
    with isolated() as lab, gateways(lab.root) as web:
        lab.env['FIXTURE_ONLY'] = 'test&only'
        base = f"""    server: https://{LO}:{web.server_port}
    username: tester
    password_env: FIXTURE_ONLY
    auth_state_file: auto
"""
        lab.write(f"""profiles:
  ac:
    protocol: anyconnect
{base}  sdp:
    protocol: atrust
    tunnel_certificate_file: '{lab.root / "cert.pem"}'
    auth_type: auth/psw
    login_domain: test
{base}  browser:
    protocol: atrust
    auth_type: auth/cas
    login_domain: sso
    server: https://{LO}:{web.server_port}
    auth_state_file: auto
listeners:
  ac: {{listen: "127.0.0.1:0", via: ac}}
  sdp: {{listen: "127.0.0.1:0", via: sdp}}
""")
        url = f'https://{LO}:{web.server_port}'
        lab.run('auth-info', '--server', url, ok=False)
        lab.run('start')
        untrusted = json.loads(lab.run('doctor', '--via', 'ac', LO, 22, '--json', ok=False))
        assert untrusted['checks'][-1]['code'] == 'certificate', untrusted
        failure = lab.status()['details']['ac']
        assert failure['state'] == 'failed' and 'retry_at' not in failure
        lab.run('stop')
        lab.env['SSL_CERT_FILE'] = str(lab.root / 'ca.pem')
        assert lab.info('auth-info', '--server', url)['protocol'] == 'atrust'
        assert lab.info('auth-info', '--server', url, '--protocol', 'anyconnect')['detected']
        for name in ('ac', 'sdp'):
            lab.run('login', '--via', name, '--non-interactive')
        del lab.env['FIXTURE_ONLY']
        lab.run('login', '--via', 'browser', '--browser', Path(__file__).with_name('browser.py'))
        lab.run('login', '--via', 'browser', '--non-interactive')
        lab.run('logout', '--via', 'browser')
        prompt(lab)
        lab.run('start')
        for name in ('ac', 'sdp'):
            lab.run('connect', name)
            assert b'10.0.0.1' in lab.run('ping', '--via', name, '--count', 1, 'host.test')
            proxy(lab, name)
        assert web.dpd.wait(2)
        lab.run('tcping', '--via', 'sdp', '--count', 1, 'host.test', 22)
        lab.run('tcping', '--via', 'sdp', '--count', 1, 'Other.TEST.', 22)
        lab.run('tcping', '--via', 'sdp', '--count', 1, 'host.test', 9999, ok=False)
        assert lab.info('doctor', '--via', 'sdp', 'host.test', 22)['ok']
        missing = json.loads(lab.run('doctor', '--json', '--via', 'sdp',
                                     'unpublished.invalid', 22, ok=False))
        assert missing['checks'][-2]['stage'] == 'vpn' and missing['checks'][-2]['state'] == 'ok'
        assert missing['checks'][-1]['code'] == 'dns', missing
        # A direct VPN listener must not start an SSH client.
        import select
        with sp.Popen(lab.cmd('forward', '--via', 'sdp', 0, 'host.test:22'),
                      stderr=sp.PIPE, env=lab.env) as child:
            try:
                assert select.select([child.stderr], [], [], 5)[0]
                line = child.stderr.readline().decode()
                assert line.startswith('local 127.0.0.1:'), line
                with socket.create_connection((LO, int(line.split(':')[-1])), timeout=5) as s:
                    s.sendall(b'forward-test')
                    assert s.makefile('rb').read(12) == b'forward-test'
            finally:
                child.terminate()
                child.wait(5)
        n = web.connected
        web.active.shutdown(socket.SHUT_RDWR)
        for _ in range(60):
            if web.connected > n and lab.status()['profiles']['ac'] == 'ready':
                break
            time.sleep(.1)
        else:
            raise AssertionError('no automatic recovery')
        lab.run('disconnect', 'ac')
        n = web.connected
        time.sleep(1.2)
        assert web.connected == n and lab.status()['profiles']['ac'] == 'disconnected'
        for name in ('ac', 'sdp'):
            lab.run('logout', '--via', name)
            lab.run('login', '--via', name, '--non-interactive', ok=False)
        # The CLI can supply credentials even when the daemon has no such variable.
        lab.env['FIXTURE_ONLY'] = 'test&only'
        lab.run('login', '--non-interactive', '--via', 'ac')
        lab.run('logout', '--via', 'ac')
        assert b'test&only' not in lab.run('logs')
        lab.run('stop')
        lab.run('add', url, '--name', 'added', '--protocol', 'anyconnect', '--listen', 0,
                '--non-interactive', '--username', 'tester', '--password-env', 'FIXTURE_ONLY')
        assert lab.status()['profiles']['added'] == 'ready'
        lab.run('stop')
        form_checks(lab, web, url)
        transport_checks(lab, web, url)
    print('HTTPS redirects, XML challenge, deflate, DTLS data/DPD and blocked UDP fallback passed')
    print('TLS, password login and restore, CSTP/DNS/DPD, recovery, aTrust TCP/L3, ICMP, mixed proxies and logout passed')


if __name__ == '__main__':
    main()
