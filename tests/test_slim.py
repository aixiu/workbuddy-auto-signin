import ast
import builtins
import contextlib
import io
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import signin  # noqa: E402


class TestSlim(unittest.TestCase):

    def test_no_undefined_globals(self):
        src = (ROOT / "signin.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        defined = set()
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                defined.add(node.name)
            elif isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        defined.add(target.id)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    defined.add(alias.asname or alias.name.split(".")[0])
        used = {n.id for n in ast.walk(tree)
                if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        for scope in ast.walk(tree):
            if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                local = {a.arg for a in scope.args.args}
                for n in ast.walk(scope):
                    if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
                        local.add(n.id)
                    elif isinstance(n, ast.ExceptHandler) and n.name:
                        local.add(n.name)
                    elif isinstance(n, (ast.Import, ast.ImportFrom)):
                        for alias in n.names:
                            local.add(alias.asname or alias.name.split(".")[0])
                used -= local
        local_names = {"__file__", "__name__", "_check_auth", "_note_http",
                       "_stop_for_auth", "parse_date", "add", "e", "recheck"}
        missing = used - defined - set(dir(builtins)) - local_names
        self.assertEqual(missing, set(), "未定义引用：%s" % sorted(missing))

    def test_cloud_only_features_removed(self):
        for name in ("bind_account", "credential_plan", "_run_auth_helper",
                     "_serverchan_notify", "run_doctor", "_run_lock"):
            self.assertFalse(hasattr(signin, name), "%s 应已从云端精简版移除" % name)

    def test_parse_argv(self):
        self.assertEqual(signin._parse_argv([]), "auto")
        self.assertEqual(signin._parse_argv(["silent"]), "silent")
        self.assertEqual(signin._parse_argv(["-h"]), "help")
        with self.assertRaises(ValueError):
            signin._parse_argv(["--account", "work"])
        with self.assertRaises(ValueError):
            signin._parse_argv(["auto", "extra"])

    def test_validate_session_plaintext(self):
        session = {"auth": {"accessToken": "abc123"}, "account": {"uid": "u1"}}
        signin._validate_session(session)
        self.assertIs(signin.resolve_session(session), session)

    def test_validate_session_envelope_rejected(self):
        session = {"auth": {"accessToken": {"$wbEncrypted": 1}}, "account": {"uid": "u1"}}
        with self.assertRaises(signin.AuthError) as ctx:
            signin.resolve_session(session)
        self.assertEqual(ctx.exception.reason, "UNSUPPORTED_ENVELOPE")

    def test_budget_parse(self):
        old = os.environ.get("WORKBUDDY_BUDGET_SECONDS")
        try:
            os.environ.pop("WORKBUDDY_BUDGET_SECONDS", None)
            self.assertEqual(signin._parse_budget(), (420.0, None))
            os.environ["WORKBUDDY_BUDGET_SECONDS"] = "abc"
            self.assertEqual(signin._parse_budget()[0], 420.0)
            os.environ["WORKBUDDY_BUDGET_SECONDS"] = "99999"
            self.assertEqual(signin._parse_budget()[0], 540.0)
        finally:
            if old is None:
                os.environ.pop("WORKBUDDY_BUDGET_SECONDS", None)
            else:
                os.environ["WORKBUDDY_BUDGET_SECONDS"] = old

    def test_redact(self):
        signin._sensitive_values.add("secret123")
        try:
            self.assertEqual(signin._redact("token=secret123"), "token=[REDACTED]")
        finally:
            signin._sensitive_values.discard("secret123")

    def test_no_auth_when_file_missing(self):
        old = os.environ.get("WORKBUDDY_AUTH_FILE")
        os.environ["WORKBUDDY_AUTH_FILE"] = os.path.join(
            tempfile.gettempdir(), "_no_such_auth_file_.info")
        buf = io.StringIO()
        try:
            with contextlib.redirect_stdout(buf):
                code = signin._run("status")
        finally:
            if old is None:
                os.environ.pop("WORKBUDDY_AUTH_FILE", None)
            else:
                os.environ["WORKBUDDY_AUTH_FILE"] = old
        self.assertEqual(code, 2)
        self.assertIn("NO_AUTH", buf.getvalue())

    def test_help(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = signin._run("help")
        self.assertEqual(code, 0)
        self.assertIn("HELP", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
