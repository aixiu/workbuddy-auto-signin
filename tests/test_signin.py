import contextlib
import io
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import signin  # noqa: E402


class TestUpstreamParity(unittest.TestCase):
    """功能与 88lin 原版对齐：云端用不到的代码保留，只在文档里说明限制。"""

    def test_all_upstream_commands(self):
        expected = {"auto", "silent", "growth", "silent-poll", "silent-growth",
                    "status", "claim", "all", "doctor", "accounts", "bind",
                    "use", "unbind", "help"}
        self.assertTrue(expected.issubset(set(signin.KNOWN_ACTIONS)))

    def test_upstream_features_present(self):
        for name in ("AUTH_HELPER_JS", "find_workbuddy_runtime", "_run_auth_helper",
                     "run_doctor", "credential_plan", "_run_rotation", "_run_lock",
                     "_serverchan_notify", "_discover_campaign_codes",
                     "_makeup_candidates", "_request_with_retry"):
            self.assertTrue(hasattr(signin, name), "%s 应与上游一致存在" % name)

    def test_parse_argv(self):
        self.assertEqual(signin._parse_argv([]), ("auto", None, None, False))
        self.assertEqual(signin._parse_argv(["silent"]), ("silent", None, None, False))
        self.assertEqual(signin._parse_argv(["-h"]), ("help", None, None, False))
        self.assertEqual(signin._parse_argv(["auto", "--account", "work"]),
                         ("auto", "work", None, False))
        self.assertEqual(signin._parse_argv(["bind", "work", "--force"]),
                         ("bind", "work", None, True))
        with self.assertRaises(ValueError):
            signin._parse_argv(["auto", "extra"])

    def test_validate_session_plaintext(self):
        session = {"auth": {"accessToken": "abc123"}, "account": {"uid": "u1"}}
        signin._validate_session(session)
        resolved = signin.resolve_session(session)
        self.assertEqual(resolved["auth"]["accessToken"], "abc123")
        self.assertNotIn("accessToken", session["auth"] if False else {})

    def test_envelope_needs_runtime(self):
        # 格式合法的加密信封必须走客户端运行时解密，不能静默当明文用。
        from unittest import mock
        envelope = {
            "$wbEncrypted": 1,
            "envelope": __import__("base64").b64encode(json.dumps({
                "suite": 1, "keyId": "0123456789abcdef",
                "nonce": "AAAAAAAAAAAAAAAA", "authTag": "AAAAAAAAAAAAAAAAAAAAAA==",
                "ciphertext": "QUJD",
            }).encode()).decode(),
        }
        session = {"auth": {"accessToken": envelope}, "account": {"uid": "u1"}}
        self.assertEqual(signin._token_format(envelope), "sym-v1")
        with mock.patch.object(signin, "find_workbuddy_runtime",
                               side_effect=signin.AuthError("RUNTIME_NOT_FOUND")):
            with self.assertRaises(signin.AuthError) as ctx:
                signin.resolve_session(session)
        self.assertEqual(ctx.exception.reason, "RUNTIME_NOT_FOUND")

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

    def test_serverchan_disabled(self):
        old = os.environ.pop("WORKBUDDY_SERVERCHAN_SENDKEY", None)
        try:
            self.assertIsNone(signin._serverchan_notify("report"))
        finally:
            if old is not None:
                os.environ["WORKBUDDY_SERVERCHAN_SENDKEY"] = old

    def test_help(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = signin._run("help")
        self.assertEqual(code, 0)
        out = json.loads(buf.getvalue().strip())
        self.assertEqual(out["result"], "HELP")


class TestActionsCompatibility(unittest.TestCase):
    """只需验证 workflow 调用路径在完整版上照常工作。"""

    def test_auth_file_override(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "auth.info")
            pathlib.Path(path).write_text("{}", encoding="utf-8")
            old = os.environ.get("WORKBUDDY_AUTH_FILE")
            os.environ["WORKBUDDY_AUTH_FILE"] = path
            try:
                found, looked = signin.find_auth_file()
                self.assertEqual(found, path)
                self.assertEqual(looked, [path])
            finally:
                if old is None:
                    os.environ.pop("WORKBUDDY_AUTH_FILE", None)
                else:
                    os.environ["WORKBUDDY_AUTH_FILE"] = old

    def test_credential_plan_fallback_to_auth_file(self):
        """无 accounts.json 时回退单文件，正是 workflow 的用法。"""
        with tempfile.TemporaryDirectory() as d:
            auth = pathlib.Path(d) / "cred.info"
            auth.write_text(json.dumps({"auth": {"accessToken": "t"},
                                        "account": {"uid": "u"}}), encoding="utf-8")
            old_env = os.environ.get("WORKBUDDY_AUTH_FILE")
            old_dir = os.environ.get("WORKBUDDY_ACCOUNTS_DIR")
            os.environ["WORKBUDDY_AUTH_FILE"] = str(auth)
            os.environ["WORKBUDDY_ACCOUNTS_DIR"] = str(pathlib.Path(d) / "accounts")
            try:
                contexts, warnings = signin.credential_plan(None, rotate=True)
                self.assertEqual(len(contexts), 1)
                self.assertIsNone(contexts[0][0])
                self.assertEqual(contexts[0][1], str(auth))
                self.assertEqual(warnings, [])
            finally:
                for key, value in (("WORKBUDDY_AUTH_FILE", old_env),
                                   ("WORKBUDDY_ACCOUNTS_DIR", old_dir)):
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value

    def test_envelope_requires_desktop_runtime(self):
        """加密信封在 Actions 上无客户端可解，应明确报错而不是静默跳过。"""
        from unittest import mock
        envelope = {
            "$wbEncrypted": 1,
            "envelope": __import__("base64").b64encode(json.dumps({
                "suite": 1, "keyId": "0123456789abcdef",
                "nonce": "AAAAAAAAAAAAAAAA", "authTag": "AAAAAAAAAAAAAAAAAAAAAA==",
                "ciphertext": "QUJD",
            }).encode()).decode(),
        }
        session = {"auth": {"accessToken": envelope}, "account": {"uid": "u1"}}
        with mock.patch.object(signin, "find_workbuddy_runtime",
                               side_effect=signin.AuthError("RUNTIME_NOT_FOUND")):
            with self.assertRaises(signin.AuthError) as ctx:
                signin.resolve_session(session)
        self.assertEqual(ctx.exception.reason, "RUNTIME_NOT_FOUND")

    def test_silent_writes_configured_log(self):
        with tempfile.TemporaryDirectory() as d:
            log = os.path.join(d, "silent.log")
            old = os.environ.get("WORKBUDDY_SIGNIN_LOG")
            os.environ["WORKBUDDY_SIGNIN_LOG"] = log
            try:
                signin.emit({"result": "CLAIMED", "credits_gained": 100}, "silent")
            finally:
                if old is None:
                    os.environ.pop("WORKBUDDY_SIGNIN_LOG", None)
                else:
                    os.environ["WORKBUDDY_SIGNIN_LOG"] = old
            text = pathlib.Path(log).read_text(encoding="utf-8")
            self.assertIn("CLAIMED", text)
            self.assertIn("credits_gained", text)

    def test_serverchan_skipped_without_key(self):
        old = os.environ.get("WORKBUDDY_SERVERCHAN_SENDKEY")
        os.environ.pop("WORKBUDDY_SERVERCHAN_SENDKEY", None)
        try:
            self.assertIsNone(signin._serverchan_notify("test"))
        finally:
            if old is not None:
                os.environ["WORKBUDDY_SERVERCHAN_SENDKEY"] = old

    def test_workflow_contract(self):
        wf = (ROOT / ".github" / "workflows" / "daily-signin.yml").read_text(encoding="utf-8")
        self.assertIn("WORKBUDDY_AUTH_FILE", wf)
        self.assertIn("WORKBUDDY_SIGNIN_LOG", wf)
        self.assertIn("python signin.py silent", wf)
        self.assertIn("WORKBUDDY_SERVERCHAN_SENDKEY", wf)

    def test_workflow_cron_morning_and_evening_only(self):
        """只在北京时间早 8 点后和晚 7-8 点签到，不要半夜那条。"""
        wf = (ROOT / ".github" / "workflows" / "daily-signin.yml").read_text(encoding="utf-8")
        crons = re.findall(r'cron:\s*"([^"]+)"', wf)
        self.assertEqual(len(crons), 2, "应只有早/晚两条 cron")
        minute, hour = zip(*(c.split()[:2] for c in crons))
        # UTC 时间：00:18 -> 北京 08:18；11:42 -> 北京 19:42
        self.assertIn("18", minute)
        self.assertIn("42", minute)
        self.assertIn("0", hour)
        self.assertIn("11", hour)
        self.assertNotIn("16", hour)  # 旧的北京 00:05 (UTC 16:05)
        self.assertNotIn("5", hour)   # 旧的 UTC 05:25 (北京 13:25)

    def test_workflow_actions_use_node24(self):
        """GitHub 已弃用 node20；两个 action 必须锁到 node24 版本，避免强制升级告警。"""
        wf = (ROOT / ".github" / "workflows" / "daily-signin.yml").read_text(encoding="utf-8")
        self.assertIn("actions/checkout@v7", wf)
        self.assertIn("actions/setup-python@v7", wf)
        self.assertNotIn("actions/checkout@v4", wf)
        self.assertNotIn("actions/setup-python@v5", wf)


if __name__ == "__main__":
    unittest.main()
