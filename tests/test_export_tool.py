"""导出工具的契约测试：不依赖真实凭据或客户端运行时。"""

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import signin  # noqa: E402

spec = importlib.util.spec_from_file_location(
    "export_plaintext", os.path.join(ROOT, "tools", "export_plaintext.py"))
export_plaintext = importlib.util.module_from_spec(spec)
spec.loader.exec_module(export_plaintext)


class ExportPlaintextTest(unittest.TestCase):
    def test_default_output_is_gitignored(self):
        with open(os.path.join(ROOT, ".gitignore"), encoding="utf-8") as fh:
            ignored = fh.read()
        self.assertIn(export_plaintext.DEFAULT_OUTPUT, ignored)

    def test_export_writes_plaintext_session(self):
        resolved = {"auth": {"accessToken": "plain.TOKEN-123"},
                    "account": {"uid": "u1"}}
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "auth.json")
            with mock.patch.object(signin, "load_session", return_value={}), \
                 mock.patch.object(signin, "resolve_session", return_value=resolved):
                path = export_plaintext.export("dummy.info", out)
            self.assertEqual(path, out)
            with open(out, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), resolved)

    def test_export_rejects_envelope_token(self):
        resolved = {"auth": {"accessToken": {"$wbEncrypted": 1, "envelope": "x"}},
                    "account": {"uid": "u1"}}
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(signin, "load_session", return_value={}), \
                 mock.patch.object(signin, "resolve_session", return_value=resolved):
                with self.assertRaises(signin.AuthError):
                    export_plaintext.export("dummy.info", os.path.join(tmp, "x.json"))

    def test_export_uses_explicit_auth_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "auth.json")
            with mock.patch.object(signin, "load_session", return_value={}) as load, \
                 mock.patch.object(signin, "resolve_session", return_value={
                     "auth": {"accessToken": "abc"}, "account": {"uid": "u"}}):
                export_plaintext.export("my.info", out)
            load.assert_called_once_with("my.info")


if __name__ == "__main__":
    unittest.main()
