"""Runs bin/aws-op-creds for real, against fake `op` and `security` commands."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

HELPER = Path(__file__).resolve().parent.parent / "bin" / "aws-op-creds"

pytestmark = pytest.mark.skipif(shutil.which("shlock") is None, reason="needs shlock (macOS)")

FAKE_OP = """#!/bin/sh
cat >/dev/null
echo call >>"$FAKE_DIR/op-calls"
sleep 1
[ -z "${FAKE_OP_FAIL:-}" ] || exit 1
echo "AKIAFAKE fakesecret"
"""

# One-entry Keychain: only the value passed to -w matters here.
FAKE_SECURITY = """#!/bin/sh
case "$1" in
  find-generic-password) cat "$FAKE_DIR/entry" 2>/dev/null ;;
  -i) sed 's/.* -w "\\(.*\\)"$/\\1/' >"$FAKE_DIR/entry.$$" &&
    mv "$FAKE_DIR/entry.$$" "$FAKE_DIR/entry" ;;
esac
"""


@pytest.fixture
def env(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("op", FAKE_OP), ("security", FAKE_SECURITY)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    return {
        "HOME": str(tmp_path),
        "PATH": f"{bin_dir}{os.pathsep}/usr/bin:/bin",
        "OP_BIN": str(bin_dir / "op"),
        "FAKE_DIR": str(tmp_path),
    }


def run_parallel(env, count):
    procs = [
        subprocess.Popen(["/bin/sh", str(HELPER), "Vault", "item"], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(count)
    ]
    return [(p.communicate(timeout=30)[0], p.returncode) for p in procs]


def op_calls(tmp_path):
    return len((tmp_path / "op-calls").read_text().splitlines())


def test_parallel_calls_share_one_request(env, tmp_path):
    results = run_parallel(env, 8)
    assert [code for _, code in results] == [0] * 8
    assert {json.loads(out)["AccessKeyId"] for out, _ in results} == {"AKIAFAKE"}
    assert op_calls(tmp_path) == 1


def test_waiting_calls_share_a_failure_but_a_later_call_retries(env, tmp_path):
    failed = run_parallel({**env, "FAKE_OP_FAIL": "1"}, 4)
    assert all(code != 0 and out == "" for out, code in failed)
    assert op_calls(tmp_path) == 1
    marker = next((tmp_path / "Library/Caches/aws-op-creds").glob("*.failed"))
    marker.write_text(str(int(marker.read_text()) - 5))  # the failure is in the past
    assert run_parallel(env, 1)[0][1] == 0
    assert op_calls(tmp_path) == 2


def test_log_names_the_request_without_credentials(env, tmp_path):
    run_parallel(env, 1)
    log = (tmp_path / "Library/Logs/aws-op-creds.log").read_text()
    assert "default/Vault/item asking 1Password" in log
    assert "AKIAFAKE" not in log and "fakesecret" not in log
