#!/usr/bin/env python3
"""Random SOCKS5 traffic generator for exercising the live stats view.

Runs a local TCP echo backend and a pool of worker threads that repeatedly open
SOCKS5 sessions through the proxy. Successful sessions relay a random amount of
data with random delays; other sessions exercise failure paths such as bad
credentials, refused targets, unsupported methods, malformed requests and
clients disconnecting mid-handshake.
"""

import argparse
import random
import signal
import socket
import socketserver
import struct
import sys
import threading
import time

TIMEOUT = 5.0
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 1080
DEFAULT_USER = "username"
DEFAULT_PASSWORD = "password"
DEFAULT_WORKERS = 6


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
        pass


def start_echo_server():
    server = EchoServer(("127.0.0.1", 0), EchoHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


# -- SOCKS5 helpers --------------------------------------------------------


def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError(f"unexpected EOF after {len(data)}/{n} bytes")
        data.extend(chunk)
    return bytes(data)


def open_proxy(host, port, user, password):
    sock = socket.create_connection((host, port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)

    sock.sendall(bytes([5, 1, 2]))
    if recv_exact(sock, 2) != bytes([5, 2]):
        sock.close()
        raise OSError("proxy rejected username/password auth method")

    u = user.encode()
    p = password.encode()
    sock.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
    if recv_exact(sock, 2) != bytes([1, 0]):
        sock.close()
        raise OSError("proxy authentication failed")

    return sock


def authenticate(sock, user, password):
    u = user.encode()
    p = password.encode()
    sock.sendall(bytes([1, len(u)]) + u + bytes([len(p)]) + p)
    return recv_exact(sock, 2)


def socks_connect(sock, host, port, domain=False):
    if domain:
        name = host.encode()
        request = bytes([5, 1, 0, 3, len(name)]) + name
    else:
        request = bytes([5, 1, 0, 1]) + socket.inet_aton(host)
    sock.sendall(request + struct.pack("!H", port))

    ver, rep, _rsv, atyp = recv_exact(sock, 4)
    if ver != 5:
        raise OSError(f"unexpected reply version {ver}")

    if atyp == 1:
        recv_exact(sock, 4)
    elif atyp == 4:
        recv_exact(sock, 16)
    elif atyp == 3:
        recv_exact(sock, recv_exact(sock, 1)[0])
    else:
        raise OSError(f"unexpected reply address type {atyp}")
    recv_exact(sock, 2)
    return rep


def closed_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# -- Session generators ----------------------------------------------------


def session_relay(host, port, user, password, echo_port, abrupt=False):
    sock = open_proxy(host, port, user, password)
    try:
        domain = random.random() < 0.15
        target = "localhost" if domain else "127.0.0.1"
        rep = socks_connect(sock, target, echo_port, domain=domain)
        if rep != 0:
            return

        size = random.choice(
            (
                random.randint(1, 1024),
                random.randint(1024, 32768),
                random.randint(32768, 262144),
            )
        )
        remaining = size
        while remaining > 0:
            chunk_len = min(
                remaining, random.choice((64, 256, 1024, 4096, 8192))
            )
            chunk = random.randbytes(chunk_len)
            sock.sendall(chunk)
            if recv_exact(sock, chunk_len) != chunk:
                return
            remaining -= chunk_len
            time.sleep(random.uniform(0.005, 0.08))

        if not abrupt:
            sock.shutdown(socket.SHUT_WR)
            try:
                sock.recv(1)
            except OSError:
                pass
    finally:
        sock.close()


def session_bad_auth(host, port, user, password):
    sock = socket.create_connection((host, port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    try:
        sock.sendall(bytes([5, 1, 2]))
        if recv_exact(sock, 2) != bytes([5, 2]):
            return
        if random.random() < 0.5:
            authenticate(sock, user, password + "-wrong")
        else:
            authenticate(sock, "nonexistent-user", password)
    finally:
        sock.close()


def session_connect_refused(host, port, user, password):
    sock = open_proxy(host, port, user, password)
    try:
        target_port = closed_port()
        if random.random() < 0.25:
            socks_connect(
                sock, "localhost", target_port, domain=True
            )
        else:
            socks_connect(sock, "127.0.0.1", target_port)
    finally:
        sock.close()


def session_no_methods(host, port, _user, _password):
    sock = socket.create_connection((host, port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    try:
        methods = random.choice(
            (
                bytes([5, 1, 0]),
                bytes([5, 2, 0, 1]),
                bytes([5, 1, 0xFF]),
            )
        )
        sock.sendall(methods)
        recv_exact(sock, 2)
    finally:
        sock.close()


def session_bad_request(host, port, user, password):
    sock = open_proxy(host, port, user, password)
    try:
        if random.random() < 0.5:
            # Unsupported BIND command.
            request = bytes([5, 2, 0, 1]) + socket.inet_aton("127.0.0.1")
            request += struct.pack("!H", 80)
        else:
            # Unknown address type.
            request = bytes([5, 1, 0, 9]) + socket.inet_aton("127.0.0.1")
            request += struct.pack("!H", 80)
        sock.sendall(request)
        recv_exact(sock, 10)
    finally:
        sock.close()


def session_abort_early(host, port, _user, _password):
    sock = socket.create_connection((host, port), timeout=TIMEOUT)
    sock.settimeout(TIMEOUT)
    try:
        choice = random.random()
        if choice < 0.5:
            # Close immediately after connecting.
            return
        if choice < 0.75:
            # Partial greeting.
            sock.sendall(bytes([5, 1]))
        else:
            # Complete greeting, then close before authenticating.
            sock.sendall(bytes([5, 1, 2]))
            recv_exact(sock, 2)
        time.sleep(random.uniform(0.0, 0.15))
    finally:
        sock.close()


ACTIONS = [
    ("relay", 55, lambda a, e: session_relay(a.host, a.port, a.user, a.password, e)),
    (
        "relay-abrupt",
        5,
        lambda a, e: session_relay(
            a.host, a.port, a.user, a.password, e, abrupt=True
        ),
    ),
    ("bad-auth", 10, lambda a, e: session_bad_auth(a.host, a.port, a.user, a.password)),
    (
        "connect-refused",
        10,
        lambda a, e: session_connect_refused(a.host, a.port, a.user, a.password),
    ),
    ("no-methods", 4, lambda a, e: session_no_methods(a.host, a.port, a.user, a.password)),
    ("bad-request", 5, lambda a, e: session_bad_request(a.host, a.port, a.user, a.password)),
    ("abort-early", 11, lambda a, e: session_abort_early(a.host, a.port, a.user, a.password)),
]
TOTAL_WEIGHT = sum(weight for _, weight, _ in ACTIONS)


def pick_action():
    roll = random.uniform(0, TOTAL_WEIGHT)
    for name, weight, fn in ACTIONS:
        roll -= weight
        if roll <= 0:
            return name, fn
    return ACTIONS[0][0], ACTIONS[0][2]


# -- Runtime ----------------------------------------------------------------


class State:
    def __init__(self, args, echo_port):
        self.args = args
        self.echo_port = echo_port
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.started = 0
        self.active = 0
        self.completed = 0
        self.errors = 0
        self.counts = {}

    def claim_session(self):
        with self.lock:
            if self.args.sessions and self.started >= self.args.sessions:
                return False
            self.started += 1
            self.active += 1
            return True

    def finish_session(self, name, failed):
        with self.lock:
            self.active -= 1
            self.completed += 1
            self.counts[name] = self.counts.get(name, 0) + 1
            if failed:
                self.errors += 1


def worker(state):
    args = state.args
    while not state.stop.is_set():
        if not state.claim_session():
            return

        name, action = pick_action()
        failed = False
        try:
            action(args, state.echo_port)
        except (OSError, EOFError, ValueError):
            # Expected when the server closes a rejected/failed session.
            failed = True
        finally:
            state.finish_session(name, failed)

        if not args.sessions:
            state.stop.wait(random.uniform(0.02, 0.35))


def print_summary(state):
    with state.lock:
        parts = " ".join(
            f"{name}={count}" for name, count in sorted(state.counts.items())
        )
        print(
            f"sessions started={state.started} active={state.active} "
            f"completed={state.completed} closed={state.errors} {parts}",
            flush=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--user", default=DEFAULT_USER)
    parser.add_argument("--password", default=DEFAULT_PASSWORD)
    parser.add_argument(
        "--workers", type=int, default=DEFAULT_WORKERS, help="concurrent clients"
    )
    parser.add_argument(
        "--sessions",
        type=int,
        default=0,
        help="stop after this many sessions (0 = run until interrupted)",
    )
    parser.add_argument(
        "--summary-interval",
        type=float,
        default=5.0,
        help="seconds between progress summaries (0 to disable)",
    )
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args()

    if args.workers < 1:
        parser.error("--workers must be >= 1")
    if args.sessions < 0:
        parser.error("--sessions must be >= 0")
    if args.seed is not None:
        random.seed(args.seed)

    echo_server, echo_port = start_echo_server()
    state = State(args, echo_port)

    def handle_signal(_signum, _frame):
        state.stop.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    print(
        f"simulating SOCKS5 traffic on {args.host}:{args.port} "
        f"with {args.workers} workers (echo backend port {echo_port})",
        flush=True,
    )

    threads = [
        threading.Thread(target=worker, args=(state,), daemon=True)
        for _ in range(args.workers)
    ]
    for thread in threads:
        thread.start()

    next_summary = time.monotonic() + args.summary_interval
    while not state.stop.wait(0.2):
        with state.lock:
            done = (
                args.sessions > 0
                and state.started >= args.sessions
                and state.active == 0
            )
        if done:
            state.stop.set()
            break
        if (
            args.summary_interval > 0
            and time.monotonic() >= next_summary
        ):
            print_summary(state)
            next_summary = time.monotonic() + args.summary_interval

    for thread in threads:
        thread.join(timeout=TIMEOUT)
    print_summary(state)
    echo_server.shutdown()
    echo_server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
