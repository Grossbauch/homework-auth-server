import socket
import subprocess
import sys
import time


def request(port, command):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(1)
        client.sendto(command.encode(), ("127.0.0.1", port))
        return client.recv(1024).decode()


def test_server(executable):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]

    with subprocess.Popen([executable, "root", "secret", str(port)]) as server:
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    admin = request(port, "login root secret\n").rstrip("\n")
                    break
                except socket.timeout:
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise

            assert admin.isascii() and admin.isdigit()
            assert request(port, "") == "error: empty command\n"
            assert request(port, "invalid") == "error: unknown command\n"
            assert request(port, "login root") == "error: invalid arguments number\n"
            for invalid in ("-1", "+1", admin + "x", str(2**64)):
                assert request(port, f"logout {invalid}") == "error: invalid session\n"
            assert request(port, f"adduser {admin} alice password") == "ok\n"
            user = request(port, "login alice password").strip()
            assert user.isascii() and user.isdigit()
            assert request(port, f"deluser {user} root") == "error: permission denied\n"
            assert request(port, f"deluser {admin} alice") == "ok\n"
            assert request(port, f"logout {user}") == "error: invalid session\n"
            assert request(port, f"logout {admin}") == "ok\n"
        finally:
            server.terminate()
            server.wait(timeout=5)
        assert server.returncode == 0


if __name__ == "__main__":
    test_server(sys.argv[1])
