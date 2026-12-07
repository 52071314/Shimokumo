"""控制台认证测试：固定 administrator + config.yaml 密码登录与改密。

运行：python3 tests/test_console_auth.py
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import waf.console as console_mod
from waf.config import load_config
from waf.store import Store

PWA = "Str0ng!Pass2026"
PWB = "EvenN3w!Pass"
LINE_RE = re.compile(
    r'(?m)^(\s*console_password\s*:\s*)(?:"[^"]*"|\'[^\']*\'|[^\s#]*)([ \t]*(?:#.*)?)$')


class ConsoleAuthTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.cfg_path = self.dir / "config.yaml"
        shutil.copy(ROOT / "config.yaml", self.cfg_path)
        self.cfg = load_config(self.cfg_path)
        self.store = Store(str(self.dir / "waf.db"))
        # 让 ConsoleService 的改密写回临时 config.yaml，而非工程真实配置
        self.orig_root = console_mod.project_root
        console_mod.project_root = lambda: self.dir
        self.svc = console_mod.ConsoleService(self.cfg, self.store)

    def tearDown(self):
        console_mod.project_root = self.orig_root
        self.tmp.cleanup()

    def _set_password(self, pw: str = PWA):
        text = self.cfg_path.read_text(encoding="utf-8")
        new_text, n = LINE_RE.subn(
            lambda m: m.group(1) + json.dumps(pw, ensure_ascii=False) + m.group(2), text, count=1)
        self.assertEqual(n, 1, "未找到 console_password 配置行")
        self.cfg_path.write_text(new_text, encoding="utf-8")
        self.cfg.setdefault("auth", {})["console_password"] = pw

    def test_default_placeholder_blocks_login(self):
        """默认占位密码必须拒绝登录。"""
        ok, err, sess = self.svc.login("administrator", "CHANGE_ME")
        self.assertFalse(ok)
        self.assertEqual(err, "password_not_configured")
        self.assertIsNone(sess)
        self.assertFalse(self.svc.password_configured())
        self.assertEqual(self.svc.console_username(), "administrator")

    def test_login_success_with_config_password(self):
        """配置密码后可登录，会话有效，登出后失效。"""
        self._set_password()
        ok, err, sess = self.svc.login("administrator", PWA)
        self.assertTrue(ok, err)
        self.assertTrue(sess)
        acct = self.svc.account_by_session(sess)
        self.assertIsNotNone(acct)
        self.assertEqual(acct["id"], "administrator")
        self.svc.logout(sess)
        self.assertIsNone(self.svc.account_by_session(sess))

    def test_wrong_username_or_password_rejected(self):
        """错误用户名/密码均拒绝。"""
        self._set_password()
        for u, p in (("admin", PWA), ("administrator", "wrong"), ("", "")):
            ok, err, sess = self.svc.login(u, p)
            self.assertFalse(ok)
            self.assertEqual(err, "invalid_credentials")
            self.assertIsNone(sess)

    def test_change_password_validation(self):
        """改密输入校验。"""
        self._set_password()
        cases = [
            (("bad", PWB, PWB), "old_password_invalid"),
            ((PWA, "short", "short"), "password_too_short"),
            ((PWA, PWB, "Different123"), "password_mismatch"),
            ((PWA, "CHANGE_ME", "CHANGE_ME"), "password_weak"),
        ]
        for args, err in cases:
            ok, got = self.svc.change_password(*args)
            self.assertFalse(ok)
            self.assertEqual(got, err)

    def test_change_password_persists_to_yaml(self):
        """改密写回 yaml，新密码立即生效，旧密码失效，行内注释保留。"""
        self._set_password()
        ok, err = self.svc.change_password(PWA, PWB, PWB)
        self.assertTrue(ok, err)
        disk = load_config(self.cfg_path)
        self.assertEqual(disk["auth"]["console_password"], PWB)
        self.assertIn("必须自行修改为强密码", self.cfg_path.read_text(encoding="utf-8"))
        self.assertFalse(self.svc.login("administrator", PWA)[0])
        self.assertTrue(self.svc.login("administrator", PWB)[0])

    def test_special_char_password_roundtrip(self):
        """含引号、中文、#、反斜杠的密码可正确往返 yaml 并用于登录。"""
        pw = 'P@ss"中文#\\word'
        self._set_password(pw)
        ok, err, sess = self.svc.login("administrator", pw)
        self.assertTrue(ok, err)
        new = 'N3w"中文#\\密码'
        ok, err = self.svc.change_password(pw, new, new)
        self.assertTrue(ok, err)
        disk = load_config(self.cfg_path)
        self.assertEqual(disk["auth"]["console_password"], new)
        self.assertTrue(self.svc.login("administrator", new)[0])

    def test_settings_still_work_after_auth_change(self):
        """认证改造未破坏防护设置读写。"""
        ok, errors = self.svc.update_settings({"difficulty": 9, "ip_monitor_level": 7})
        self.assertTrue(ok, errors)
        self.assertEqual(self.svc.get_settings()["difficulty"], 9)


if __name__ == "__main__":
    unittest.main(verbosity=2)
