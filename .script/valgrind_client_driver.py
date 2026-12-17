#!/usr/bin/env python3
"""Automated interactive run of the monitor client under valgrind.

Drives the real curses UI through a pty while a normal (non-valgrind) server
runs for it, covering login failure/retry, dashboard, logs, sessions, users
dialogs, config, error overlay and clean exit.
"""

import argparse
import fcntl
import os
import pty
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time

ADMIN_MAGIC = b"ABFR"


# -- Small helpers ---------------------------------------------------------


def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise AssertionError(f"unexpected EOF after {len(data)}/{n} bytes")
        data.extend(chunk)
    return bytes(data)


def expect_eof(sock):
    sock.settimeout(5)
    try:
        data = sock.recv(1)
    except (ConnectionResetError, BrokenPipeError):
        return
    if data != b"":
        raise AssertionError(f"expected EOF, got {data!r}")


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


def socks_open(port, user, password):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.settimeout(5)
    sock.sendall(b"\x05\x01\x02")
    assert recv_exact(sock, 2) == b"\x05\x02"
    u = user.encode()
    p = password.encode()
    sock.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
    assert recv_exact(sock, 2) == b"\x01\x00"
    return sock


def socks_connect(sock, host, port):
    sock.sendall(
        b"\x05\x01\x00\x01" + socket.inet_aton(host) + struct.pack("!H", port)
    )
    reply = recv_exact(sock, 4)
    assert reply[:2] == b"\x05\x00", reply
    recv_exact(sock, 4 + 2)
    return sock


def wait_admin(port, timeout=30.0):
    deadline = time.monotonic() + timeout
    while True:
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=1)
            return sock
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


# -- PTY driver ------------------------------------------------------------


class Tui:
    def __init__(self, cmd, env, rows=40, cols=120, pass_fds=()):
        master, slave = pty.openpty()
        fcntl.ioctl(
            slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0)
        )
        self.master = master
        self.proc = subprocess.Popen(
            cmd,
            stdin=slave,
            stdout=slave,
            stderr=slave,
            env=env,
            close_fds=True,
            pass_fds=pass_fds,
        )
        os.close(slave)
        self.buf = bytearray()
        self.lock = threading.Lock()
        self.reader = threading.Thread(target=self._read_loop, daemon=True)
        self.reader.start()

    def _read_loop(self):
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                return
            if not data:
                return
            with self.lock:
                self.buf.extend(data)

    def mark(self):
        with self.lock:
            return len(self.buf)

    def wait_for(self, needle, start=0, timeout=90.0):
        if isinstance(needle, str):
            needle = needle.encode()
        deadline = time.monotonic() + timeout
        while True:
            with self.lock:
                data = bytes(self.buf)
            if needle in data[start:]:
                return
            if self.proc.poll() is not None:
                raise AssertionError(
                    f"client exited ({self.proc.returncode}) before {needle!r}; "
                    f"tail={data[-500:]!r}"
                )
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"timed out waiting for {needle!r}; tail={data[-800:]!r}"
                )
            time.sleep(0.05)

    def send(self, data, delay=0.15):
        if isinstance(data, str):
            data = data.encode()
        os.write(self.master, data)
        time.sleep(delay)

    def send_wait(self, data, needle, timeout=90.0, delay=0.15):
        start = self.mark()
        self.send(data, delay)
        self.wait_for(needle, start=start, timeout=timeout)

    def close(self):
        try:
            os.close(self.master)
        except OSError:
            pass


def run(server_bin, client_bin, report_path):
    socks_port, admin_port = free_ports(2)
    tmp = tempfile.mkdtemp(prefix="valgrind-client-")
    echo = None
    server = None
    lingering = None
    tui = None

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
            f"handshake_timeout_seconds=30\n"
            f"connect_timeout_seconds=30\n"
            f"relay_timeout_seconds=120\n"
            f"log_enabled=true\n"
            f"log_path={log_path}\n"
            f"user=admin:adminpass:ADMIN\n"
            f"user=monitor:monpass:MONITOR\n"
            f"user=user:userpass\n"
        )

    valgrind_log = os.path.join(tmp, "valgrind.log")
    suppressions = os.path.join(tmp, "valgrind.supp")
    shutil.copy2(".script/valgrind.supp", suppressions)
    valgrind_client = os.path.join(tmp, "client")
    shutil.copy2(client_bin, valgrind_client)
    vg_cmd = [
        "valgrind",
        "--leak-check=full",
        "--show-leak-kinds=all",
        "--errors-for-leak-kinds=definite,indirect",
        "--track-origins=yes",
        "--track-fds=yes",
        "--num-callers=30",
        "--error-exitcode=99",
        f"--suppressions={suppressions}",
        f"--log-file={valgrind_log}",
        valgrind_client,
        "-a",
        "127.0.0.1",
        "-p",
        str(admin_port),
    ]

    env = dict(os.environ)
    env["TERM"] = "xterm-256color"
    env["LANG"] = "C.UTF-8"
    env["LC_ALL"] = "C.UTF-8"

    try:
        # First try while nothing listens on the admin port, to cover the
        # connection error overlay and retry flow.
        tui = Tui(vg_cmd, env)
        tui.wait_for("username", timeout=120.0)
        start = tui.mark()
        tui.send("admin\nadminpass\n\n", delay=0.1)
        tui.wait_for("Connection refused", start=start, timeout=90.0)

        # Start a normal server and populate records/sessions for the UI.
        echo = EchoServer(("127.0.0.1", 0), EchoHandler)
        threading.Thread(target=echo.serve_forever, daemon=True).start()
        echo_port = echo.server_address[1]

        server = subprocess.Popen(
            [server_bin, "-f", config],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        probe = wait_admin(admin_port)
        probe.close()

        relay = socks_connect(
            socks_open(socks_port, "user", "userpass"), "127.0.0.1", echo_port
        )
        log_payload = b"populate logs"
        relay.sendall(log_payload)
        assert recv_exact(relay, len(log_payload)) == log_payload
        relay.shutdown(socket.SHUT_WR)
        expect_eof(relay)
        relay.close()

        # One active session so the sessions panel has a row.
        lingering = socks_connect(
            socks_open(socks_port, "user", "userpass"), "127.0.0.1", echo_port
        )
        lingering.sendall(b"stay alive")
        assert recv_exact(lingering, 10) == b"stay alive"

        # Dismiss the error overlay, then log in with the retained credentials.
        start = tui.mark()
        tui.send("\n\t\t\n", delay=0.1)
        tui.wait_for("session status", start=start, timeout=120.0)
        time.sleep(2.0)

        # Dashboard: stats timer, live log controls.
        for key in ("+", "-", "m", "t", "v", "v"):
            tui.send(key, delay=0.8)

        # Logs panel: filters, apply/reset, pagination and hotkeys.
        tui.send_wait("l", "filters")
        time.sleep(1.0)
        tui.send("\n", delay=0.4)  # enable time-from checkbox
        tui.send("\t", delay=0.3)  # move to from-year input
        tui.send("-", delay=0.3)
        tui.send("+", delay=0.3)
        tui.send("\t" * 16, delay=0.5)
        tui.send("user\t\n", delay=1.5)  # filter username + apply
        tui.send("\t\n", delay=0.5)  # reset filters
        tui.send("b", delay=1.2)
        tui.send("m", delay=0.8)
        tui.send("r", delay=0.5)

        # Sessions panel.
        tui.send_wait("s", "id state")
        time.sleep(1.0)
        for key in ("r", "b", "m"):
            tui.send(key, delay=0.6)

        # Users panel: create, change password, change role, delete, error.
        tui.send_wait("u", "role       username")
        time.sleep(1.0)
        tui.send_wait("n", "new user")
        tui.send("cliuser\nclipass\n", delay=0.3)
        tui.send("\t\n", delay=0.4)  # select MONITOR role
        created = tui.mark()
        tui.send("\t\t\t\n", delay=1.2)  # confirm
        tui.wait_for("MONITOR    cliuser", start=created, timeout=60.0)
        for _ in range(3):
            tui.send("\x1bOB", delay=0.4)
        tui.send_wait("p", "change password")
        tui.send("newpass\n\t\n", delay=1.5)
        tui.send_wait("r", "change role")
        tui.send("\n\t\t\t\t\n", delay=1.5)
        tui.send_wait("x", "delete user")
        tui.send("\t\n", delay=1.5)
        tui.send_wait("n", "new user")
        tui.send("admin\nx\n", delay=0.3)
        tui.send("\t\t\t\t\n", delay=0.4)
        tui.wait_for("Error response from server", timeout=60.0)
        tui.send("\n", delay=0.8)  # dismiss overlay

        # Config panel: num input, checkbox, apply (batch set) and reset.
        tui.send_wait("c", "handshake buffer size")
        time.sleep(1.2)
        tui.send("+", delay=0.4)
        tui.send("-", delay=0.4)
        tui.send("\t\t\t\t\t", delay=0.5)
        tui.send("\n", delay=0.4)
        tui.send("\n", delay=0.4)
        tui.send("\t\t", delay=0.3)
        tui.send("\n", delay=1.2)  # apply
        tui.send("\t\n", delay=1.0)  # reset

        # Back to dashboard and clean exit.
        tui.send("d", delay=0.8)
        tui.send("q", delay=0.2)
        try:
            returncode = tui.proc.wait(timeout=60)
        except subprocess.TimeoutExpired:
            tui.proc.kill()
            returncode = tui.proc.wait()
            raise AssertionError("client did not exit on q")

        if returncode not in (0, 99):
            with tui.lock:
                tail = bytes(tui.buf[-1000:])
            raise AssertionError(f"client exited with {returncode}: {tail!r}")
        print(f"client under valgrind: ok (exit {returncode})")
    finally:
        if tui is not None:
            if tui.proc.poll() is None:
                tui.proc.terminate()
                try:
                    tui.proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    tui.proc.kill()
                    tui.proc.wait()
            tui.close()
        if lingering is not None:
            lingering.close()
        if server is not None and server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
        if echo is not None:
            echo.shutdown()
            echo.server_close()
        if os.path.exists(valgrind_log):
            with open(valgrind_log, "rb") as src, open(report_path, "wb") as dst:
                shutil.copyfileobj(src, dst)
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("server", help="normal server binary for the client UI")
    parser.add_argument("client", help="client binary to run under valgrind")
    parser.add_argument("report", help="valgrind report path")
    args = parser.parse_args()
    run(args.server, args.client, args.report)


if __name__ == "__main__":
    main()
