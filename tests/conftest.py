import shutil
import socket
import subprocess
import time

import pytest

IMAP_PORT, SMTP_PORT = 13143, 13025


def _wait(port, timeout=40):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return True
        except OSError:
            time.sleep(0.5)
    return False


@pytest.fixture(scope="session")
def greenmail():
    if not shutil.which("docker"):
        pytest.skip("docker not available")
    name = "mailmcp-greenmail-test"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    run = subprocess.run(
        [
            "docker",
            "run",
            "-d",
            "--rm",
            "--name",
            name,
            "-p",
            f"127.0.0.1:{IMAP_PORT}:3143",
            "-p",
            f"127.0.0.1:{SMTP_PORT}:3025",
            "-e",
            "GREENMAIL_OPTS=-Dgreenmail.setup.test.all -Dgreenmail.hostname=0.0.0.0 "
            "-Dgreenmail.users=alice:pw@test.local,bob:pw@test.local",
            "greenmail/standalone:2.1.3",
        ],
        capture_output=True,
        text=True,
    )
    if run.returncode != 0:
        pytest.skip(f"cannot start greenmail: {run.stderr[:200]}")
    if not (_wait(IMAP_PORT) and _wait(SMTP_PORT)):
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        pytest.skip("greenmail did not start")
    time.sleep(2)
    yield {"imap_port": IMAP_PORT, "smtp_port": SMTP_PORT}
    subprocess.run(["docker", "rm", "-f", name], capture_output=True)
