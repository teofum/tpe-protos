#!/usr/bin/env python3
"""Minimal automated exercise for the server under valgrind.

Covers the SOCKS5 state machine, relay paths, DNS resolution, POP3 credential
capture, admin protocol methods, timeouts and graceful shutdown without using
the existing e2e/stats scripts.
"""

import argparse
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

TIMEOUT = 20.0
ADMIN_MAGIC = b"ABFR"

AM_STATS = 0x00
AM_LOGS = 0x01
AM_GET_CONFIG = 0x03
AM_SET_CONFIG = 0x04
AM_SET_CONFIG_BATCH = 0x05
AM_GET_CONFIG_BATCH = 0x06
AM_LIST_USERS = 0x10
AM_CREATE_USER = 0x11
AM_PASSWD_USER = 0x12
AM_GRANT_USER = 0x13
AM_DELETE_USER = 0x14
AM_LIST_SESSION = 0x20
AM_KILL_SESSION = 0x21

AR_SUCCESS = 0x00
AR_INVALID_LOGIN = 0x02
AR_UNAUTHORIZED = 0x03
AR_UNAVAILABLE = 0x04
AR_BAD_REQUEST = 0x05

ROLE_USER = 0x00
ROLE_MONITOR = 0x01
ROLE_ADMIN = 0x02

AC_RELAY_BUFFER_SIZE = 0x05
AC_HANDSHAKE_TIMEOUT_SECONDS = 0x06


def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise AssertionError(f"unexpected EOF after {len(data)}/{n} bytes")
        data.extend(chunk)
    return bytes(data)


def expect_eof(sock):
    try:
        data = sock.recv(1)
    except (ConnectionResetError, BrokenPipeError):
        return
    if data != b"":
        raise AssertionError(f"expected EOF, got {data!r}")


def wait_closed(sock):
    sock.settimeout(5)
    expect_eof(sock)


# -- Local backends --------------------------------------------------------


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            while True:
                data = self.request.recv(65536)
                if not data:
                    break
                self.request.sendall(data)
            try:
                self.request.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except (ConnectionError, OSError):
            pass


class EchoServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class EchoServerV6(EchoServer):
    address_family = socket.AF_INET6


def start_echo(address="127.0.0.1"):
    if ":" in address:
        server = EchoServerV6((address, 0), EchoHandler)
    else:
        server = EchoServer((address, 0), EchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


class Pop3Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        try:
            self.request.sendall(b"+OK fake pop3 ready\r\n")
            buf = b""
            while b"PASS " not in buf.upper():
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                buf += chunk
            self.request.sendall(b"+OK logged in\r\n")
            time.sleep(0.05)
        except (ConnectionError, OSError):
            pass


class Pop3Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


# -- Admin protocol --------------------------------------------------------


def field(value):
    encoded = value.encode()
    assert 1 <= len(encoded) <= 255
    return bytes([len(encoded)]) + encoded


def admin_connect(
    port,
    username,
    password,
    expected_status=AR_SUCCESS,
    expected_role=None,
    retry_until=None,
):
    deadline = time.monotonic() + (retry_until or 5.0)
    while True:
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)
    sock.settimeout(TIMEOUT)
    sock.sendall(ADMIN_MAGIC + field(username) + field(password))
    reply = recv_exact(sock, 6)
    assert reply[:4] == ADMIN_MAGIC, reply
    status, role = reply[4], reply[5]
    assert status == expected_status, (status, expected_status)
    if expected_role is not None:
        assert role == expected_role, (role, expected_role)
    if expected_status != AR_SUCCESS:
        expect_eof(sock)
        sock.close()
        return None
    return sock


def admin_request(sock, method, body=b"", expected_status=AR_SUCCESS):
    sock.sendall(struct.pack("!BI", method, len(body)) + body)
    header = recv_exact(sock, 6)
    resp_method, status, length = struct.unpack("!BBI", header)
    data = recv_exact(sock, length) if length else b""
    assert resp_method == method, (resp_method, method)
    assert status == expected_status, (method, status, expected_status, data[:64])
    return data


def logs_request(
    sock,
    from_ms=0,
    before_ms=0,
    types=0,
    run=0,
    session=0,
    cursor=0,
    max_records=256,
    username="",
    expected_status=AR_SUCCESS,
):
    uname = username.encode()
    body = (
        struct.pack(
            "!QQBIQQHB",
            from_ms,
            before_ms,
            types,
            run,
            session,
            cursor,
            max_records,
            len(uname),
        )
        + uname
    )
    return admin_request(sock, AM_LOGS, body, expected_status)


def parse_logs_response(data):
    assert len(data) >= 11, len(data)
    nxt, is_end, count = struct.unpack("!QBH", data[:11])
    return nxt, is_end, count


def parse_sessions_response(data):
    assert len(data) >= 9, len(data)
    psize, cursor = struct.unpack("!BQ", data[:9])
    assert len(data) == 9 + psize * 800, (psize, len(data))
    ids = []
    for i in range(psize):
        off = 9 + i * 800
        ids.append(struct.unpack("!Q", data[off : off + 8])[0])
    return psize, cursor, ids


# -- SOCKS helpers ---------------------------------------------------------


def socks_connect_tcp(port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    return sock


def socks_greeting(sock, methods=b"\x02"):
    sock.sendall(bytes([5, len(methods)]) + methods)
    return recv_exact(sock, 2)


def socks_auth(sock, user, password):
    u = user.encode()
    p = password.encode()
    sock.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
    return recv_exact(sock, 2)


def socks_open(port, user="user", password="userpass"):
    sock = socks_connect_tcp(port)
    assert socks_greeting(sock) == bytes([5, 2])
    assert socks_auth(sock, user, password) == bytes([1, 0])
    return sock


def socks_request(sock, host, port, atyp=1):
    if atyp == 1:
        addr = socket.inet_aton(host)
        req = bytes([5, 1, 0, 1]) + addr
    elif atyp == 4:
        addr = socket.inet_pton(socket.AF_INET6, host)
        req = bytes([5, 1, 0, 4]) + addr
    elif atyp == 3:
        name = host.encode()
        req = bytes([5, 1, 0, 3, len(name)]) + name
    else:
        raise ValueError(atyp)
    sock.sendall(req + struct.pack("!H", port))
    reply = recv_exact(sock, 4)
    assert reply[0] == 5, reply
    rep, atyp = reply[1], reply[3]
    if atyp == 1:
        recv_exact(sock, 4 + 2)
    elif atyp == 4:
        recv_exact(sock, 16 + 2)
    elif atyp == 3:
        ln = recv_exact(sock, 1)[0]
        recv_exact(sock, ln + 2)
    else:
        raise AssertionError(f"bad reply atyp {atyp}")
    return rep


def closed_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def free_ports(count):
    socks = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            socks.append(s)
        return [s.getsockname()[1] for s in socks]
    finally:
        for s in socks:
            s.close()


# -- Test cases ------------------------------------------------------------


def run(server_bin, report_path):
    socks_port, admin_port = free_ports(2)
    tmp = tempfile.mkdtemp(prefix="valgrind-server-")
    echo = echo6 = pop3 = None
    proc = None
    open_socks = []

    config = os.path.join(tmp, "server.conf")
    log_path = os.path.join(tmp, "access.log")
    with open(config, "w", encoding="utf-8") as f:
        f.write(
            f"socks_address=127.0.0.1\n"
            f"socks_port={socks_port}\n"
            f"admin_address=127.0.0.1\n"
            f"admin_port={admin_port}\n"
            f"handshake_buffer_size=512\n"
            f"relay_buffer_size=512\n"
            f"handshake_timeout_seconds=1\n"
            f"connect_timeout_seconds=1\n"
            f"relay_timeout_seconds=1\n"
            f"log_enabled=true\n"
            f"log_path={log_path}\n"
            f"user=admin:adminpass:ADMIN\n"
            f"user=monitor:monpass:MONITOR\n"
            f"user=user:userpass\n"
        )

    valgrind_log = os.path.join(tmp, "valgrind.log")
    valgrind_server = os.path.join(tmp, "server")
    shutil.copy2(server_bin, valgrind_server)
    vg_cmd = [
        "valgrind",
        "--leak-check=full",
        "--show-leak-kinds=all",
        "--errors-for-leak-kinds=definite,indirect",
        "--track-origins=yes",
        "--track-fds=yes",
        "--num-callers=30",
        "--error-exitcode=99",
        f"--log-file={valgrind_log}",
        valgrind_server,
        "-f",
        config,
    ]

    try:
        echo, echo_port = start_echo("127.0.0.1")
        try:
            echo6, echo6_port = start_echo("::1")
        except OSError:
            echo6 = None
        pop3 = Pop3Server(("127.0.0.1", 110), Pop3Handler)
        threading.Thread(target=pop3.serve_forever, daemon=True).start()

        proc = subprocess.Popen(
            vg_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        # First real connection also waits for the listener to come up.
        admin = admin_connect(
            admin_port,
            "admin",
            "adminpass",
            expected_role=ROLE_ADMIN,
            retry_until=30.0,
        )

        # Basic admin methods and config/session/user coverage.
        stats = admin_request(admin, AM_STATS)
        assert len(stats) == 17 * 8, len(stats)
        users = admin_request(admin, AM_LIST_USERS)
        assert len(users) >= 4

        cfg = admin_request(admin, AM_GET_CONFIG, bytes([AC_RELAY_BUFFER_SIZE]))
        assert cfg[0] == AC_RELAY_BUFFER_SIZE and cfg[1] == 0x02
        assert struct.unpack("!I", cfg[2:6])[0] == 512
        admin_request(
            admin,
            AM_SET_CONFIG,
            bytes([AC_RELAY_BUFFER_SIZE, 0x02]) + struct.pack("!I", 1024),
        )
        cfg = admin_request(admin, AM_GET_CONFIG, bytes([AC_RELAY_BUFFER_SIZE]))
        assert struct.unpack("!I", cfg[2:6])[0] == 1024
        admin_request(
            admin,
            AM_SET_CONFIG,
            bytes([AC_RELAY_BUFFER_SIZE, 0x02]) + struct.pack("!I", 512),
        )
        admin_request(admin, AM_GET_CONFIG, b"\x01", expected_status=AR_BAD_REQUEST)
        admin_request(
            admin,
            AM_SET_CONFIG,
            bytes([AC_RELAY_BUFFER_SIZE, 0x02]) + struct.pack("!I", 1),
            expected_status=AR_BAD_REQUEST,
        )
        batch = admin_request(admin, AM_GET_CONFIG_BATCH)
        assert batch[0] == 7
        new_log_path = log_path.encode()
        admin_request(
            admin,
            AM_SET_CONFIG_BATCH,
            b"\x02\x09\x03\x01\x0a\x01"
            + bytes([len(new_log_path)])
            + new_log_path,
        )
        admin_request(admin, AM_SET_CONFIG_BATCH, b"\x00", expected_status=AR_BAD_REQUEST)

        create = field("tempuser") + field("temppass") + bytes([ROLE_USER])
        admin_request(admin, AM_CREATE_USER, create)
        admin_request(admin, AM_CREATE_USER, create, expected_status=AR_BAD_REQUEST)
        admin_request(admin, AM_PASSWD_USER, field("tempuser") + field("newpass"))
        admin_request(
            admin,
            AM_GRANT_USER,
            field("tempuser") + bytes([ROLE_MONITOR]),
        )
        admin_request(admin, AM_LIST_USERS)
        admin_request(admin, AM_GRANT_USER, field("admin") + bytes([ROLE_USER]), expected_status=AR_BAD_REQUEST)
        admin_request(admin, AM_DELETE_USER, field("admin"), expected_status=AR_BAD_REQUEST)
        admin_request(admin, AM_DELETE_USER, field("tempuser"))
        admin_request(admin, AM_DELETE_USER, field("tempuser"), expected_status=AR_BAD_REQUEST)

        # 1. IPv4 relay with full-duplex data and half-close.
        sock = socks_open(socks_port)
        open_socks.append(sock)
        assert socks_request(sock, "127.0.0.1", echo_port) == 0
        payload = bytes(range(256)) * 8
        sock.sendall(payload)
        assert recv_exact(sock, len(payload)) == payload
        sock.shutdown(socket.SHUT_WR)
        expect_eof(sock)
        sock.close()
        open_socks.remove(sock)

        # 2. Domain-name resolution and relay.
        sock = socks_open(socks_port)
        open_socks.append(sock)
        assert socks_request(sock, "localhost", echo_port, atyp=3) == 0
        sock.sendall(b"domain relay")
        assert recv_exact(sock, 12) == b"domain relay"
        sock.shutdown(socket.SHUT_WR)
        expect_eof(sock)
        sock.close()
        open_socks.remove(sock)

        # 3. IPv6 target path when available.
        if echo6 is not None:
            sock = socks_open(socks_port)
            open_socks.append(sock)
            assert socks_request(sock, "::1", echo6_port, atyp=4) == 0
            sock.sendall(b"ipv6 relay")
            assert recv_exact(sock, 10) == b"ipv6 relay"
            sock.close()
            open_socks.remove(sock)

        # 4. Connection refused.
        sock = socks_open(socks_port)
        open_socks.append(sock)
        assert socks_request(sock, "127.0.0.1", closed_port()) == 5
        expect_eof(sock)
        sock.close()
        open_socks.remove(sock)

        # 5. Authentication failures (wrong password and unknown user).
        for user, password in (("user", "wrong"), ("ghost", "userpass")):
            sock = socks_connect_tcp(socks_port)
            assert socks_greeting(sock) == bytes([5, 2])
            reply = socks_auth(sock, user, password)
            assert reply[0] == 1 and reply[1] != 0
            expect_eof(sock)
            sock.close()

        # 6. No acceptable authentication methods.
        sock = socks_connect_tcp(socks_port)
        assert socks_greeting(sock, b"\x00") == bytes([5, 0xFF])
        expect_eof(sock)
        sock.close()

        # 7. Malformed greeting (wrong SOCKS version) aborts the session.
        sock = socks_connect_tcp(socks_port)
        sock.sendall(bytes([4, 1, 0]))
        expect_eof(sock)
        sock.close()

        # 8. Unsupported command and unsupported address type.
        for request in (
            bytes([5, 2, 0, 1]) + socket.inet_aton("127.0.0.1") + b"\x00\x50",
            bytes([5, 1, 0, 9]) + b"\x00\x00\x00\x00\x00\x50",
        ):
            sock = socks_open(socks_port)
            sock.sendall(request)
            reply = recv_exact(sock, 10)
            assert reply[0] == 5 and reply[1] in (7, 8), reply
            expect_eof(sock)
            sock.close()

        # 9. POP3 credential capture (target port 110 triggers the sniffer).
        sock = socks_open(socks_port)
        open_socks.append(sock)
        assert socks_request(sock, "127.0.0.1", 110) == 0
        sock.sendall(b"USER pop3user\r\nPASS pop3pass\r\n")
        sock.close()
        open_socks.remove(sock)
        time.sleep(0.1)

        # 10. Handshake timeout and relay idle timeout.
        sock = socks_connect_tcp(socks_port)
        wait_closed(sock)
        sock.close()

        sock = socks_open(socks_port)
        assert socks_request(sock, "127.0.0.1", echo_port) == 0
        wait_closed(sock)
        sock.close()

        # 11. Session listing and admin kill of an active relay session.
        sock = socks_open(socks_port)
        assert socks_request(sock, "127.0.0.1", echo_port) == 0
        sock.sendall(b"keep alive")
        assert recv_exact(sock, 10) == b"keep alive"
        sessions = admin_request(admin, AM_LIST_SESSION, b"\x10" + struct.pack("!Q", 0))
        psize, _cursor, ids = parse_sessions_response(sessions)
        assert psize >= 1 and ids, (psize, ids)
        kill_id = ids[-1]
        killed = admin_request(admin, AM_KILL_SESSION, struct.pack("!Q", kill_id))
        assert struct.unpack("!Q", killed)[0] == kill_id
        wait_closed(sock)
        sock.close()
        admin_request(admin, AM_KILL_SESSION, struct.pack("!Q", 0), expected_status=AR_BAD_REQUEST)
        absent = admin_request(admin, AM_KILL_SESSION, struct.pack("!Q", 0xFFFFFFFF))
        assert struct.unpack("!Q", absent)[0] == 0xFFFFFFFF

        # 12. Log queries: pagination, type filter and credential visibility.
        data = logs_request(admin, max_records=2)
        nxt, is_end, count = parse_logs_response(data)
        assert count >= 1, (nxt, is_end, count)
        if not is_end:
            data = logs_request(admin, cursor=nxt, max_records=2)
            parse_logs_response(data)

        pop3_types = 1 << 5  # LOG_TYPE_POP3_CRED
        pop3_logs = logs_request(admin, types=pop3_types, max_records=16)
        _, _, count = parse_logs_response(pop3_logs)
        assert count >= 1 and b"pop3user" in pop3_logs, count
        logs_request(admin, max_records=0, expected_status=AR_BAD_REQUEST)

        # Toggle logging through admin config (bool path) and back.
        admin_request(admin, AM_SET_CONFIG, b"\x09\x03\x00")
        empty_logs = logs_request(admin, max_records=16)
        _, is_end, count = parse_logs_response(empty_logs)
        assert is_end == 1 and count == 0, (is_end, count)
        admin_request(admin, AM_SET_CONFIG, b"\x09\x03\x01")

        # 13. Monitor permissions and credential redaction.
        monitor = admin_connect(
            admin_port, "monitor", "monpass", expected_role=ROLE_MONITOR
        )
        stats = admin_request(monitor, AM_STATS)
        assert len(stats) == 17 * 8
        admin_request(monitor, AM_LIST_USERS)
        monitor_logs = logs_request(monitor, types=pop3_types, max_records=16)
        _, _, count = parse_logs_response(monitor_logs)
        assert b"pop3user" not in monitor_logs, count
        admin_request(monitor, AM_GET_CONFIG, b"\x05", expected_status=AR_UNAUTHORIZED)
        admin_request(monitor, AM_SET_CONFIG, b"\x09\x03\x00", expected_status=AR_UNAUTHORIZED)
        admin_request(monitor, AM_CREATE_USER, create, expected_status=AR_UNAUTHORIZED)
        admin_request(monitor, AM_KILL_SESSION, struct.pack("!Q", 1), expected_status=AR_UNAUTHORIZED)
        admin_request(monitor, 0x7F, b"", expected_status=AR_UNAVAILABLE)
        admin_request(monitor, AM_LIST_SESSION, b"\x10" + struct.pack("!Q", 0))
        monitor.close()

        # 14. Admin handshake failure modes and non-admin user rejection.
        admin_connect(admin_port, "admin", "wrong", expected_status=AR_INVALID_LOGIN)
        admin_connect(admin_port, "user", "userpass", expected_status=AR_UNAUTHORIZED)

        sock = socket.create_connection(("127.0.0.1", admin_port), timeout=TIMEOUT)
        sock.sendall(ADMIN_MAGIC + b"\x00")
        assert recv_exact(sock, 6)[:4] == ADMIN_MAGIC
        expect_eof(sock)
        sock.close()

        sock = socket.create_connection(("127.0.0.1", admin_port), timeout=TIMEOUT)
        sock.sendall(b"XXXX")
        expect_eof(sock)
        sock.close()

        # Admin handshake timeout.
        sock = socket.create_connection(("127.0.0.1", admin_port), timeout=TIMEOUT)
        wait_closed(sock)
        sock.close()

        # Oversized request DLEN drops the admin connection.
        sock = admin_connect(admin_port, "admin", "adminpass", expected_role=ROLE_ADMIN)
        sock.sendall(struct.pack("!BI", AM_STATS, 0xFFFFFFFF))
        expect_eof(sock)
        sock.close()

        admin.close()

        # Leave one live relay session open so server shutdown exercises the
        # forced session close path, then stop the server gracefully.
        sock = socks_open(socks_port)
        assert socks_request(sock, "127.0.0.1", echo_port) == 0
        open_socks.append(sock)

        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise AssertionError("server did not exit on SIGTERM")
        wait_closed(sock)
        sock.close()
        open_socks.remove(sock)

        output = proc.stdout.read() if proc.stdout else ""
        if proc.returncode not in (0, 99):
            raise AssertionError(
                f"server exited with status {proc.returncode}: {output}"
            )
        if output.strip():
            print(output.strip())
        print(f"server under valgrind: ok (exit {proc.returncode})")
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        for sock in open_socks:
            try:
                sock.close()
            except OSError:
                pass
        for srv in (echo, echo6, pop3):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except OSError:
                    pass
        if os.path.exists(valgrind_log):
            with open(valgrind_log, "rb") as src, open(report_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("server", help="server binary")
    parser.add_argument("report", help="valgrind report path")
    args = parser.parse_args()
    run(args.server, args.report)


if __name__ == "__main__":
    main()
