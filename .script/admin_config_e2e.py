#!/usr/bin/env python3
"""Exercise GET/SET CONFIG and batch methods on a real admin listener."""

import os
import socket
import struct
import subprocess
import sys
import tempfile
import time


def recv_exact(sock, length):
    data = bytearray()
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise AssertionError("admin connection closed during response")
        data.extend(chunk)
    return bytes(data)


def free_ports():
    socks = [socket.socket(), socket.socket()]
    try:
        for sock in socks:
            sock.bind(("127.0.0.1", 0))
        return [sock.getsockname()[1] for sock in socks]
    finally:
        for sock in socks:
            sock.close()


def connect_admin(port, user, password, expected_role):
    sock = socket.create_connection(("127.0.0.1", port), timeout=2)
    sock.settimeout(2)
    user = user.encode()
    password = password.encode()
    sock.sendall(
        b"ABFR" + bytes([len(user)]) + user + bytes([len(password)]) + password
    )
    assert recv_exact(sock, 6) == b"ABFR" + bytes([0, expected_role])
    return sock


def request(sock, method, body, expected_status, expected_data=b""):
    sock.sendall(struct.pack("!BI", method, len(body)) + body)
    response_method, status, length = struct.unpack("!BBI", recv_exact(sock, 6))
    data = recv_exact(sock, length)
    assert response_method == method, (response_method, method)
    assert status == expected_status, (status, expected_status)
    assert data == expected_data, (data, expected_data)


def run(server):
    socks_port, admin_port = free_ports()
    long_user = "u" * 255
    with tempfile.TemporaryDirectory() as workdir:
        with tempfile.TemporaryFile(mode="w+") as log:
            proc = subprocess.Popen(
                [
                    server, "-p", str(socks_port), "-P", str(admin_port),
                    "-u", "admin:pass:ADMIN",
                    "-u", "monitor:pass:MONITOR",
                    "-u", f"{long_user}:pass:ADMIN",
                ],
                cwd=workdir,
                stdout=log,
                stderr=subprocess.STDOUT,
            )
            try:
                deadline = time.monotonic() + 5
                while True:
                    if proc.poll() is not None:
                        raise AssertionError(f"server exited: {proc.returncode}")
                    try:
                        probe = socket.create_connection(
                            ("127.0.0.1", admin_port), timeout=0.2
                        )
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise AssertionError("admin listener did not start")
                        time.sleep(0.05)
                    else:
                        probe.close()
                        break

                with connect_admin(admin_port, "admin", "pass", 2) as admin:
                    request(
                        admin, 0x03, b"\x05", 0,
                        b"\x05\x02" + struct.pack("!I", 8192),
                    )
                    request(admin, 0x04, b"\x05\x02" + struct.pack("!I", 16384), 0)
                    request(
                        admin, 0x03, b"\x05", 0,
                        b"\x05\x02" + struct.pack("!I", 16384),
                    )

                    request(admin, 0x04, b"\x09\x03\x00", 0)
                    request(admin, 0x03, b"\x09", 0, b"\x09\x03\x00")
                    request(admin, 0x04, b"\x0a\x01\x07new.log", 0)
                    request(admin, 0x03, b"\x0a", 0, b"\x0a\x01\x07new.log")
                    long_path = b"x" * 255
                    request(admin, 0x04, b"\x0a\x01\xff" + long_path, 0)
                    request(admin, 0x03, b"\x0a", 0, b"\x0a\x01\xff" + long_path)

                    request(admin, 0x04, b"\x09\x03\x02", 5)
                    request(admin, 0x03, b"\x09", 0, b"\x09\x03\x00")
                    request(admin, 0x03, b"\x01", 5)

                    new_relay_size = b"\x05\x02" + struct.pack("!I", 32768)
                    invalid_timeout = b"\x06\x02" + struct.pack("!I", 0)
                    request(
                        admin, 0x05, b"\x02" + new_relay_size + invalid_timeout,
                        5,
                    )
                    request(
                        admin, 0x03, b"\x05", 0,
                        b"\x05\x02" + struct.pack("!I", 16384),
                    )

                    listening_key = b"\x01\x02" + struct.pack("!I", socks_port - 1)
                    request(
                        admin, 0x05, b"\x02" + new_relay_size + listening_key,
                        5,
                    )
                    request(
                        admin, 0x03, b"\x05", 0,
                        b"\x05\x02" + struct.pack("!I", 16384),
                    )

                    request(
                        admin, 0x05,
                        b"\x02" + new_relay_size + b"\x0a\x01\x09batch.log",
                        0,
                    )
                    request(admin, 0x03, b"\x05", 0, new_relay_size)
                    request(admin, 0x03, b"\x0a", 0, b"\x0a\x01\x09batch.log")
                    request(
                        admin, 0x04,
                        b"\x01\x02" + struct.pack("!I", socks_port - 1), 5,
                    )
                    request(admin, 0x03, b"\x01", 5)

                    batch = b"\x07"
                    for key, number in ((4, 512), (5, 32768), (6, 30),
                                        (7, 30), (8, 120)):
                        batch += bytes([key, 2]) + struct.pack("!I", number)
                    batch += b"\x09\x03\x00\x0a\x01\x09batch.log"
                    request(admin, 0x06, b"", 0, batch)
                    request(admin, 0x06, b"\x00", 5)

                with connect_admin(admin_port, "monitor", "pass", 1) as monitor:
                    request(monitor, 0x03, b"\x09", 3)
                    request(monitor, 0x04, b"\x09\x03\x01", 3)
                    request(monitor, 0x05, b"\x01\x09\x03\x01", 3)
                    request(monitor, 0x06, b"", 3)

                with connect_admin(admin_port, long_user, "pass", 2) as max_user:
                    request(max_user, 0x03, b"\x09", 0, b"\x09\x03\x00")
            except Exception:
                log.seek(0)
                print(log.read(), file=sys.stderr)
                raise
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    run(os.path.abspath(sys.argv[1]))
    print("admin GET/SET CONFIG e2e: ok")
