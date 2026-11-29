"""Exercise inquire chain selection, preference confirmation, and cancellation via PTY."""
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import sys
import termios
import time

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = "commands::cert::execute::chain_selector::tests::chain_prompt_child"


def test_binary():
    build = subprocess.run(
        [
            "cargo",
            "test",
            "-p",
            "aster_acme_cli",
            "--locked",
            "--no-run",
            "--message-format=json",
        ],
        cwd=ROOT,
        check=True,
        text=True,
        capture_output=True,
    )
    for line in build.stdout.splitlines():
        item = json.loads(line)
        if (
            item.get("reason") == "compiler-artifact"
            and item.get("executable")
            and item.get("profile", {}).get("test")
        ):
            return item["executable"]
    raise RuntimeError("could not locate the CLI test executable")


def run_case(binary, name, keys, expected):
    master, slave = pty.openpty()
    fcntl.ioctl(master, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 60, 0, 0))
    before = termios.tcgetattr(slave)
    process = subprocess.Popen(
        [binary, "--exact", FIXTURE, "--ignored", "--nocapture"],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        cwd=ROOT,
        env={**os.environ, "TERM": "xterm-256color", "NO_COLOR": "1", "ASTER_ACME_CHAIN_CASE": name},
    )
    transcript = bytearray()
    deadline = time.monotonic() + 10
    sent = 0
    confirm_sent = False
    try:
        while time.monotonic() < deadline:
            if select.select([master], [], [], 0.05)[0]:
                try:
                    transcript.extend(os.read(master, 65536))
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
            output = bytes(transcript)
            if sent == 0 and b"Certificate chain:" in output:
                if keys:
                    os.write(master, keys[0])
                sent = 1
            if name == "alternate" and sent == 1 and b"Prefer this chain" in output and not confirm_sent:
                os.write(master, b"y\r")
                confirm_sent = True
            if process.poll() is not None:
                # Exit does not imply that the PTY output has been consumed.
                while select.select([master], [], [], 0)[0]:
                    try:
                        remaining = os.read(master, 65536)
                    except OSError as error:
                        if error.errno == errno.EIO:
                            break
                        raise
                    if not remaining:
                        break
                    transcript.extend(remaining)
                break
        assert process.poll() is not None, bytes(transcript).decode(errors="replace")
        assert process.wait(timeout=1) == 0, bytes(transcript).decode(errors="replace")
        output = bytes(transcript).replace(b"\r", b"")
        if name in ("confirm-timeout", "confirm-cancel"):
            assert b"Prefer this chain" in output, bytes(transcript).decode(errors="replace")
        assert expected.encode() in output, bytes(transcript).decode(errors="replace")
        after = termios.tcgetattr(slave)
        if sys.platform == "darwin":
            # macOS sets PENDIN when canonical mode is restored after raw input;
            # it is pending kernel work, not a changed terminal configuration.
            before[3] &= ~termios.PENDIN
            after[3] &= ~termios.PENDIN
        assert after == before, f"terminal mode was not restored for {name}: {before!r} -> {after!r}"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)
        os.close(slave)


def main():
    binary = test_binary()
    run_case(binary, "default", [b"\r"], "CHAIN_PROMPT_DEFAULT")
    run_case(binary, "alternate", [b"\x1b[B\r"], "CHAIN_PROMPT_ALTERNATE_REMEMBER=true")
    run_case(binary, "escape", [b"\x1b"], "CHAIN_PROMPT_CTRL_C")
    run_case(binary, "ctrl-c", [b"\x03"], "CHAIN_PROMPT_CTRL_C")
    run_case(binary, "timeout", [], "CHAIN_PROMPT_TIMEOUT")
    run_case(binary, "confirm-timeout", [b"\x1b[B\r"], "CHAIN_PROMPT_TIMEOUT")
    run_case(binary, "cancel", [], "CHAIN_PROMPT_CTRL_C")
    run_case(binary, "confirm-cancel", [b"\x1b[B\r"], "CHAIN_PROMPT_CTRL_C")
    print("Certificate chain inquire PTY selection/cancellation: passed")


if __name__ == "__main__":
    main()
