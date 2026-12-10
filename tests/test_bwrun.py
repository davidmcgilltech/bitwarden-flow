import contextlib
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import bwrun

ID = "00000000-0000-0000-0000-000000000001"
OTHER = "00000000-0000-0000-0000-000000000002"
EXE = os.path.abspath(sys.executable)
BWS = "/opt/homebrew/bin/bws"
CONFIG = {"tasks": {"dev": {
    "keychain_service": "fake-service",
    "keychain_account": "fake-account",
    "argv": [EXE, "-I", "-c", "pass"],
    "secrets": {"EXAMPLE_API_KEY": ID},
}}}


def reply(value=b"fake-child-value", sid=ID):
    return json.dumps({"id": sid, "value": value.decode()}).encode()


class ScopedLauncher(unittest.TestCase):
    def test_single_exact_fetch_and_no_parent_or_token_in_child(self):
        before = {"UNRELATED_SECRET": "unrelated", "EXAMPLE_API_KEY": "preexisting",
                  "BWS_ACCESS_TOKEN": "wrong-parent-token", "PATH": "/bad"}
        with patch.dict(os.environ, before, clear=True):
            with patch("bwrun.subprocess.run", side_effect=[
                subprocess.CompletedProcess([], 0, b"fake-vault-token\n"),
                subprocess.CompletedProcess([], 0, reply()),
            ]) as run, patch("bwrun.os.execve") as execute:
                bwrun.launch(CONFIG, "dev", Path("/fake-home"), BWS)
            self.assertEqual(dict(os.environ), before)
        keychain, lookup = run.call_args_list
        self.assertEqual(keychain.args[0], [bwrun.SECURITY, "find-generic-password",
                                          "-s", "fake-service", "-a", "fake-account", "-w"])
        self.assertNotIn("BWS_ACCESS_TOKEN", keychain.kwargs["env"])
        self.assertEqual(lookup.args[0], [BWS, "secret", "get", ID, "--output", "json"])
        self.assertEqual(lookup.kwargs["env"]["BWS_ACCESS_TOKEN"], "fake-vault-token")
        execute.assert_called_once_with(EXE, CONFIG["tasks"]["dev"]["argv"], {
            "PATH": bwrun.SAFE_PATH, "EXAMPLE_API_KEY": "fake-child-value"})

    def test_missing_second_secret_does_not_launch_or_leak(self):
        config = copy.deepcopy(CONFIG)
        config["tasks"]["dev"]["secrets"]["OTHER_API_KEY"] = OTHER
        failure = subprocess.CalledProcessError(
            1, ["bws"], output=b"fake-value", stderr=b"fake-token")
        with patch("bwrun.subprocess.run", side_effect=[
            subprocess.CompletedProcess([], 0, b"fake-token\n"),
            subprocess.CompletedProcess([], 0, reply()),
            failure,
        ]), patch("bwrun.os.execve") as execute, self.assertRaisesRegex(
            bwrun.LaunchError, "^Bitwarden lookup failed; task was not started$"
        ):
            bwrun.launch(config, "dev", Path("/fake-home"), BWS)
        execute.assert_not_called()

    def test_keychain_failure_never_reaches_bitwarden(self):
        with patch("bwrun.subprocess.run", side_effect=OSError) as run, patch(
            "bwrun.os.execve"
        ) as execute, self.assertRaisesRegex(bwrun.LaunchError, "^Keychain access failed"):
            bwrun.launch(CONFIG, "dev", Path("/fake-home"), BWS)
        self.assertEqual(run.call_count, 1)
        execute.assert_not_called()

    def test_empty_malformed_or_mismatched_response_fails_closed(self):
        for data in (reply(sid=OTHER), reply(b""), b"bad JSON", b'{"value":"fake"}'):
            with self.subTest(data=data), patch("bwrun.capture", side_effect=[
                b"fake-token\n", data
            ]), patch("bwrun.os.execve") as execute, self.assertRaises(bwrun.LaunchError):
                bwrun.launch(CONFIG, "dev", Path("/fake-home"), BWS)
            execute.assert_not_called()

    def test_invalid_config_rejected_before_retrieval(self):
        for key in ("BWS_ACCESS_TOKEN", "PATH", "DYLD_INSERT_LIBRARIES", "not-valid"):
            config = copy.deepcopy(CONFIG)
            config["tasks"]["dev"]["secrets"][key] = ID
            with self.subTest(key=key), patch("bwrun.capture") as fetch, self.assertRaises(bwrun.LaunchError):
                bwrun.launch(config, "dev", Path("/fake-home"), BWS)
            fetch.assert_not_called()

    def test_untrusted_config_and_extra_args_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "tasks.json"
            path.write_text(json.dumps(CONFIG))
            path.chmod(0o600)
            self.assertEqual(bwrun.read_config(path), CONFIG)
            linked = path.with_name("linked.json")
            linked.symlink_to(path)
            with self.assertRaises(bwrun.LaunchError):
                bwrun.read_config(linked)
            path.chmod(0o622)
            with self.assertRaises(bwrun.LaunchError):
                bwrun.read_config(path)
        with contextlib.redirect_stderr(io.StringIO()), patch("bwrun.read_config") as load:
            self.assertEqual(bwrun.main(["dev", "unexpected"]), 2)
        load.assert_not_called()

    def test_real_child_receives_only_scoped_environment(self):
        # The vendor calls are fake, but the final subprocess really starts.
        code = """
import json, os
assert os.environ['EXAMPLE_API_KEY'] == 'fake-child-value'
assert 'UNRELATED_SECRET' not in os.environ
assert 'BWS_ACCESS_TOKEN' not in os.environ
print(json.dumps({'status': 'ran'}))
"""
        config = copy.deepcopy(CONFIG)
        config["tasks"]["dev"]["argv"] = [EXE, "-I", "-c", code]
        real_run = subprocess.run
        with patch.dict(os.environ, {"UNRELATED_SECRET": "fake-unrelated"}):
            with patch("bwrun.capture", side_effect=[b"fake-vault-token\n", reply()]):
                with patch("bwrun.os.execve", side_effect=lambda _, argv, env: self.assertEqual(
                    real_run(argv, env=env, check=True, capture_output=True, text=True).stdout.strip(),
                    '{"status": "ran"}',
                )) as execute:
                    bwrun.launch(config, "dev", Path("/fake-home"), BWS)
            execute.assert_called_once()
            self.assertNotIn("EXAMPLE_API_KEY", os.environ)


if __name__ == "__main__":
    unittest.main()
