#!/usr/bin/env python3
"""Exercise user management through a real admin listener."""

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


def field(value):
    encoded = value.encode()
    assert 1 <= len(encoded) <= 255
    return bytes([len(encoded)]) + encoded


def connect_admin(port, username, password, expected_status, expected_role=0):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    sock.settimeout(5)
    sock.sendall(b"ABFR" + field(username) + field(password))
    assert recv_exact(sock, 6) == b"ABFR" + bytes([expected_status, expected_role])
    return sock


def request(sock, method, body=b"", expected_status=0, expected_data=b""):
    sock.sendall(struct.pack("!BI", method, len(body)) + body)
    response_method, status, length = struct.unpack("!BBI", recv_exact(sock, 6))
    data = recv_exact(sock, length)
    assert (response_method, status, data) == (
        method, expected_status, expected_data
    ), (response_method, status, data[:64])


def list_body(users):
    return struct.pack("!I", len(users)) + b"".join(
        field(username) + bytes([role]) for username, role in sorted(users)
    )


def run(server):
    socks_port, admin_port = free_ports()
    with tempfile.TemporaryDirectory() as workdir:
        with tempfile.TemporaryFile(mode="w+") as log:
            proc = subprocess.Popen(
                [server, "-p", str(socks_port), "-P", str(admin_port),
                 "-u", "admin:pass:ADMIN", "-u", "monitor:pass:MONITOR"],
                cwd=workdir, stdout=log, stderr=subprocess.STDOUT,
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

                users = [("admin", 2), ("monitor", 1)]
                with connect_admin(admin_port, "admin", "pass", 0, 2) as admin:
                    with connect_admin(admin_port, "monitor", "pass", 0, 1) as monitor:
                        request(monitor, 0x10, expected_data=list_body(users))
                        request(monitor, 0x11, field("bob") + field("pw") + b"\x00", 3)

                    create = field("bob") + field("secret") + b"\x00"
                    request(admin, 0x11, create, expected_data=field("bob") + b"\x00")
                    request(admin, 0x11, create, 5)
                    users.append(("bob", 0))
                    request(admin, 0x10, expected_data=list_body(users))

                    request(admin, 0x12, field("bob") + field("new"), expected_data=field("bob"))
+                   request(admin, 0x13, field("bob") + b"\x01", expected_data=field("bob") + b"\x01")
                    users[-1] = ("bob", 1)
                    with connect_admin(admin_port, "bob", "secret", 2):
                        pass
                    with connect_admin(admin_port, "bob", "new", 0, 1) as bob:
                        request(bob, 0x10, expected_data=list_body(users))
                        request(bob, 0x14, field("admin"), 3)

                    request(admin, 0x11, field("x") + field("p") + b"\xff", 5)
                    request(admin, 0x12, field("bob") + b"\x03p\x00w", 5)
                    request(admin, 0x13, field("bob") + b"\x02\x00", 5)
                    request(admin, 0x14, field("absent"), 5)

                    long_name = "u" * 255
                    long_password = "p" * 255
                    request(admin, 0x11, field(long_name) + field(long_password) + b"\x00", expected_data=field(long_name) + b"\x00")
                    users.append((long_name, 0))
                    request(admin, 0x13, field(long_name) + b"\x01", expected_data=field(long_name) + b"\x01")
                    users[-1] = (long_name, 1)
                    with connect_admin(admin_port, long_name, long_password, 0, 1):
                        pass
                    request(admin, 0x10, expected_data=list_body(users))

                    # Cross the server's 8192-byte output buffer.
                    for index in range(34):
                        name = f"{index:03d}" + "x" * 252
                        request(admin, 0x11, field(name) + field("p") + b"\x00", expected_data=field(name) + b"\x00")
                        users.append((name, 0))
                    expected = list_body(users)
                    assert len(expected) > 8192
                    request(admin, 0x10, expected_data=expected)

                    request(admin, 0x14, field("bob"), expected_data=field("bob"))
                    with connect_admin(admin_port, "bob", "new", 2):
                        pass
                    request(admin, 0x13, field("admin") + b"\x01", 5);
                    request(admin, 0x14, field("admin"), 5)  # own user
                    # Another ADMIN deletes admin; admin's open session loses
                    # access on its next request.
                    request(admin, 0x11, field("admin2") + field("pass") + b"\x02", expected_data=field("admin2") + b"\x02")
                    with connect_admin(admin_port, "admin2", "pass", 0, 2) as admin2:
                        request(admin2, 0x14, field("admin"), expected_data=field("admin"))
                    request(admin, 0x10, expected_status=3)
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
    print("admin user methods e2e: ok")
