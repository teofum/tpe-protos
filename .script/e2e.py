#!/usr/bin/env python3
"""End-to-end smoke test for the SOCKS5 server.

Starts the server plus a local TCP echo backend, then exercises the full
protocol path: greeting, username/password auth, CONNECT, relay (including a
1 MiB transfer and half-close) and a couple of failure paths.

No external network or DNS is required; the domain-name case uses "localhost".
"""

import argparse
import errno
import os
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

TIMEOUT = 10.0
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 1080
DEFAULT_USER = "username"
DEFAULT_PASSWORD = "password"


# -- Echo backend ----------------------------------------------------------


class EchoHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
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
        # The client closing early is expected in failure tests.
        pass


def start_echo_server():
    server = EchoServer(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


# -- SOCKS5 client helpers -------------------------------------------------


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
    except ConnectionResetError:
        return
    if data != b"":
        raise AssertionError(f"expected EOF, got {data!r}")


def open_proxy(host, port, user, password):
    user = user.encode() if isinstance(user, str) else user
    password = password.encode() if isinstance(password, str) else password

    sock = socket.create_connection((host, port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)

    sock.sendall(bytes([5, 1, 2]))  # SOCKS5, one method: username/password
    ver, method = recv_exact(sock, 2)
    if (ver, method) != (5, 2):
        raise AssertionError(f"greeting reply was {(ver, method)}")

    auth = bytes([1, len(user)]) + user + bytes([len(password)]) + password
    sock.sendall(auth)
    ver, status = recv_exact(sock, 2)
    if ver != 1 or status != 0:
        raise AssertionError(f"auth reply was {(ver, status)}")

    return sock


def socks_connect(sock, host, port, domain=False):
    if domain:
        name = host.encode()
        request = bytes([5, 1, 0, 3, len(name)]) + name
    else:
        request = bytes([5, 1, 0, 1]) + socket.inet_aton(host)
    sock.sendall(request + struct.pack("!H", port))

    ver, rep, _rsv, atyp = recv_exact(sock, 4)
    if ver != 5:
        raise AssertionError(f"reply version was {ver}")

    if atyp == 1:
        recv_exact(sock, 4)
    elif atyp == 4:
        recv_exact(sock, 16)
    elif atyp == 3:
        recv_exact(sock, recv_exact(sock, 1)[0])
    else:
        raise AssertionError(f"reply address type was {atyp}")
    recv_exact(sock, 2)  # BND.PORT

    return rep


def closed_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# -- Test cases ------------------------------------------------------------


def test_ipv4_relay(args, echo_port):
    sock = open_proxy(args.host, args.port, args.user, args.password)
    try:
        rep = socks_connect(sock, "127.0.0.1", echo_port)
        assert rep == 0, f"CONNECT status {rep}"

        payload = b"hello socks5"
        sock.sendall(payload)
        assert recv_exact(sock, len(payload)) == payload

        sock.shutdown(socket.SHUT_WR)
        expect_eof(sock)
    finally:
        sock.close()


def test_large_relay(args, echo_port):
    payload = bytes(range(256)) * 4096  # 1 MiB
    chunk_size = 32768

    sock = open_proxy(args.host, args.port, args.user, args.password)
    try:
        rep = socks_connect(sock, "127.0.0.1", echo_port)
        assert rep == 0, f"CONNECT status {rep}"

        for offset in range(0, len(payload), chunk_size):
            chunk = payload[offset : offset + chunk_size]
            sock.sendall(chunk)
            assert recv_exact(sock, len(chunk)) == chunk

        # Send a final chunk and close the write side before reading it back;
        # the relay has to flush the buffered bytes before propagating the FIN.
        tail = payload[:65536]
        sock.sendall(tail)
        sock.shutdown(socket.SHUT_WR)
        assert recv_exact(sock, len(tail)) == tail
        expect_eof(sock)
    finally:
        sock.close()


def test_domain_relay(args, echo_port):
    sock = open_proxy(args.host, args.port, args.user, args.password)
    try:
        rep = socks_connect(sock, "localhost", echo_port, domain=True)
        assert rep == 0, f"CONNECT status {rep}"

        payload = b"domain name"
        sock.sendall(payload)
        assert recv_exact(sock, len(payload)) == payload

        sock.shutdown(socket.SHUT_WR)
        expect_eof(sock)
    finally:
        sock.close()


def test_connect_refused(args, _echo_port):
    port = closed_port()

    sock = open_proxy(args.host, args.port, args.user, args.password)
    try:
        rep = socks_connect(sock, "127.0.0.1", port)
        assert rep != 0, "CONNECT to a closed port succeeded"
        expect_eof(sock)
    finally:
        sock.close()


def test_auth_failure(args, _echo_port):
    sock = socket.create_connection((args.host, args.port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    try:
        sock.sendall(bytes([5, 1, 2]))
        assert recv_exact(sock, 2) == bytes([5, 2])

        user = args.user.encode() if isinstance(args.user, str) else args.user
        password = b"definitely-wrong"
        auth = bytes([1, len(user)]) + user + bytes([len(password)]) + password
        sock.sendall(auth)

        ver, status = recv_exact(sock, 2)
        assert ver == 1 and status != 0, f"auth reply was {(ver, status)}"
        expect_eof(sock)
    finally:
        sock.close()


CASES = [
    ("IPv4 relay", test_ipv4_relay),
    ("1 MiB relay + half-close", test_large_relay),
    ("domain-name relay", test_domain_relay),
    ("connect refused", test_connect_refused),
    ("authentication failure", test_auth_failure),
]


# -- Server lifecycle ------------------------------------------------------


def wait_port_free(host, port, timeout=70.0):
    deadline = time.monotonic() + timeout
    warned = False

    while True:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind((host, port))
            return
        except OSError as exc:
            if exc.errno != errno.EADDRINUSE:
                raise
        finally:
            sock.close()

        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.settimeout(0.2)
            probe.connect((host, port))
        except OSError:
            pass
        else:
            raise RuntimeError(f"{host}:{port} is already in use")
        finally:
            probe.close()

        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"{host}:{port} is stuck in TIME_WAIT; wait a minute or free it"
            )
        if not warned:
            print(f"waiting for {host}:{port} to become available...")
            warned = True
        time.sleep(1)


def start_server(path, args, log):
    # Newer servers parse these; older ones simply ignore argv.
    cmd = [
        path,
        "-l",
        args.host,
        "-p",
        str(args.port),
        "-u",
        f"{args.user}:{args.password}",
    ]

    proc = subprocess.Popen(
        cmd, stdout=log, stderr=subprocess.STDOUT, text=True
    )

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            proc.wait()
            raise RuntimeError(f"server exited with status {proc.returncode}")
        try:
            probe = socket.create_connection((args.host, args.port), timeout=0.2)
        except OSError:
            time.sleep(0.05)
        else:
            probe.close()
            return proc

    proc.terminate()
    proc.wait()
    raise RuntimeError("server did not start listening")


def dump_log(log):
    log.flush()
    log.seek(0)
    content = log.read()
    if content:
        print("--- server output ---")
        print(content, end="" if content.endswith("\n") else "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", help="path to the built server binary")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASSWORD)
    args = parser.parse_args()

    if not os.path.isfile(args.server):
        print(f"server binary not found: {args.server}", file=sys.stderr)
        return 2
    if not os.access(args.server, os.X_OK):
        print(f"server binary is not executable: {args.server}", file=sys.stderr)
        return 2
    if not (1 <= len(args.user) <= 255 and 1 <= len(args.password) <= 255):
        print("user and password must be 1..255 bytes", file=sys.stderr)
        return 2

    try:
        wait_port_free(args.host, args.port)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    log = tempfile.TemporaryFile(mode="w+")
    proc = None
    echo_server = None
    failures = 0

    try:
        echo_server, echo_port = start_echo_server()
        proc = start_server(args.server, args, log)

        for name, case in CASES:
            try:
                case(args, echo_port)
            except Exception as exc:
                failures += 1
                print(f"[FAIL] {name}: {exc}")
            else:
                print(f"[ok] {name}")

        if proc.poll() is not None:
            failures += 1
            print(f"[FAIL] server exited with status {proc.returncode}")
    except Exception as exc:
        failures += 1
        print(f"[FAIL] setup: {exc}")
    finally:
        if echo_server is not None:
            echo_server.shutdown()
            echo_server.server_close()
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if failures:
            dump_log(log)
        log.close()

    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
