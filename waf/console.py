"""控制台业务层：固定账户 administrator + config.yaml 密码登录、防护设置、动作记录、素材、站点。

登录规则：
- 无需注册，仅用户名 + 密码；用户名固定 administrator
- 密码唯一来源为 config.yaml 的 auth.console_password；保持 CHANGE_ME 时拒绝登录
- 会话 32 字节随机，仅存 SHA-256，12 小时；登出即吊销
- 控制台内可修改密码：校验旧密码后原地把新密码写回 config.yaml（保留缩进与注释）
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .config import get, project_root
from .mailer import send_otp
from .util import now_ts, iso_now, sha256, valid_email, random_token

PASSWORD_PLACEHOLDER = "CHANGE_ME"
MIN_PASSWORD_LEN = 8
ADMIN_ACCOUNT_ID = "administrator"


def _secure_eq(a: str, b: str) -> bool:
    """常数时间字符串比较（先哈希以支持任意 Unicode 且长度无关）。"""
    return hmac.compare_digest(
        hashlib.sha256(str(a).encode("utf-8")).digest(),
        hashlib.sha256(str(b).encode("utf-8")).digest(),
    )


class ConsoleService:
    def __init__(self, cfg: Dict[str, Any], store):
        self.cfg = cfg
        self.store = store
        # 把 config 默认设置灌入 settings 表（首次）
        defaults = {
            "difficulty": int(get(cfg, "waf.difficulty", 10)),
            "ip_monitor_level": int(get(cfg, "waf.ip_monitor_level", 6)),
            "proxy_monitor_level": int(get(cfg, "waf.proxy_monitor_level", 6)),
            "allow_proxy_direct": bool(get(cfg, "waf.allow_proxy_direct", False)),
            "allow_vpn_direct": bool(get(cfg, "waf.allow_vpn_direct", False)),
            "otp_ttl_seconds": int(get(cfg, "auth.otp_ttl_seconds", 30)),
            "api_base_url": get(cfg, "api.base_url", ""),
        }
        for k, v in defaults.items():
            if self.store.get_setting(k) is None:
                self.store.set_setting(k, v)
        # 固定管理员账户，仅用于会话绑定，不参与任何注册流程
        self.config_path = project_root() / "config.yaml"
        if self.store.one("SELECT id FROM accounts WHERE id=?", (ADMIN_ACCOUNT_ID,)) is None:
            self.store.execute(
                "INSERT INTO accounts(id,email,email_verified_at,role,created_at,disabled) "
                "VALUES(?,?,?,?,?,0)",
                (ADMIN_ACCOUNT_ID, "administrator@local", iso_now(), "admin", iso_now()),
            )

    # ---- OTP ----
    def _code_hash(self, code: str, email: str, purpose: str) -> str:
        return sha256(f"{code}|{email}|{purpose}".encode())

    def _can_send(self, email: str, ip: str) -> bool:
        rows = self.store.query(
            "SELECT last_sent_at FROM otps WHERE email=? ORDER BY last_sent_at DESC LIMIT 5", (email,))
        now = now_ts()
        if rows and rows[0]["last_sent_at"] and now - rows[0]["last_sent_at"] < int(get(self.cfg, "auth.otp_resend_cooldown", 60)):
            return False, "cooldown"
        hour = [r for r in rows if r["last_sent_at"] and now - r["last_sent_at"] < 3600]
        if len(hour) >= int(get(self.cfg, "auth.otp_hourly_limit_per_email", 5)):
            return False, "hourly_limit"
        return True, ""

    def send_otp(self, email: str, purpose: str, ip: str) -> Tuple[bool, str, int]:
        if not valid_email(email):
            return False, "bad_email", 0
        if not get(self.cfg, "auth.allow_registration", True) and purpose == "register":
            return False, "registration_closed", 0
        acct = self.store.one("SELECT id FROM accounts WHERE email=?", (email,))
        if purpose == "login" and acct is None:
            # 防枚举：回 sent:true 但不发信
            return True, "", int(get(self.cfg, "auth.otp_ttl_seconds", 30))
        if purpose == "register" and acct is not None:
            return False, "already_registered", 0
        ok, why = self._can_send(email, ip)
        if not ok:
            return False, why, 0
        code = f"{secrets.randbelow(1000000):06d}"
        now = now_ts()
        ttl = int(get(self.cfg, "auth.otp_ttl_seconds", 30))
        self.store.execute(
            "INSERT INTO otps(id,email,purpose,code_sha256,issued_at,expires_at,attempts,last_sent_at) "
            "VALUES(?,?,?,?,?,?,0,?)",
            (random_token(12), email, purpose, self._code_hash(code, email, purpose),
             now, now + ttl, now),
        )
        try:
            send_otp(self.cfg, email, code, purpose, ttl)
        except Exception:
            return False, "smtp_failed", ttl
        return True, "", ttl

    def verify_otp(self, email: str, code: str, purpose: str) -> Tuple[bool, str]:
        row = self.store.one(
            "SELECT * FROM otps WHERE email=? AND purpose=? AND consumed_at IS NULL "
            "ORDER BY issued_at DESC LIMIT 1", (email, purpose))
        if row is None:
            return False, "code_invalid"
        if row["expires_at"] < now_ts() - 1:
            return False, "expired"
        h = self._code_hash(code, email, purpose)
        if not secrets.compare_digest(h, row["code_sha256"]):
            attempts = row["attempts"] + 1
            self.store.execute("UPDATE otps SET attempts=? WHERE id=?", (attempts, row["id"]))
            if attempts >= int(get(self.cfg, "auth.otp_max_attempts", 3)):
                self.store.execute("UPDATE otps SET consumed_at=? WHERE id=?", (now_ts(), row["id"]))
                return False, "too_many_attempts"
            return False, "code_invalid"
        self.store.execute("UPDATE otps SET consumed_at=? WHERE id=?", (now_ts(), row["id"]))
        return True, ""

    # ---- 以下 OTP/注册方法保留仅为兼容其它模块；控制台登录/注册已不再暴露这些路由 ----
    def register(self, email: str, code: str) -> Tuple[bool, str, Optional[str]]:
        ok, err = self.verify_otp(email, code, "register")
        if not ok:
            return False, err, None
        if self.store.one("SELECT id FROM accounts WHERE email=?", (email,)):
            return False, "already_registered", None
        admins = get(self.cfg, "auth.admin_emails", []) or []
        role = "admin" if email in admins else "user"
        aid = random_token(12)
        ts = iso_now()
        self.store.execute(
            "INSERT INTO accounts(id,email,email_verified_at,role,created_at,disabled) VALUES(?,?,?,?,?,0)",
            (aid, email, ts, role, ts),
        )
        sess = self._new_session(aid)
        return True, "", sess

    # ---- 控制台账户：固定 administrator + config.yaml 密码 ----
    def console_username(self) -> str:
        return str(get(self.cfg, "auth.console_username", "administrator") or "administrator")

    def console_password(self) -> str:
        return str(get(self.cfg, "auth.console_password", "") or "")

    def password_configured(self) -> bool:
        """密码是否已在 yaml 中自行设置（非占位符）。"""
        pw = self.console_password().strip()
        return bool(pw) and pw.upper() != PASSWORD_PLACEHOLDER.upper()

    def login(self, username: str, password: str) -> Tuple[bool, str, Optional[str]]:
        """用户名 + 密码登录；仅接受固定管理员账户，密码来自 config.yaml。"""
        if not self.password_configured():
            return False, "password_not_configured", None
        if not _secure_eq(str(username or "").strip(), self.console_username()):
            return False, "invalid_credentials", None
        if not _secure_eq(str(password or ""), self.console_password()):
            return False, "invalid_credentials", None
        acct = self.store.one("SELECT id,disabled FROM accounts WHERE id=?", (ADMIN_ACCOUNT_ID,))
        if acct is None or acct["disabled"]:
            return False, "invalid_credentials", None
        return True, "", self._new_session(ADMIN_ACCOUNT_ID)

    def change_password(self, old_password: str, new_password: str,
                        confirm_password: str) -> Tuple[bool, str]:
        """校验旧密码后更新密码，并原地把新密码写回 config.yaml 持久化。"""
        if not self.password_configured():
            return False, "password_not_configured"
        if not _secure_eq(str(old_password or ""), self.console_password()):
            return False, "old_password_invalid"
        new = str(new_password or "")
        if len(new) < MIN_PASSWORD_LEN:
            return False, "password_too_short"
        if new != str(confirm_password or ""):
            return False, "password_mismatch"
        if new.strip().upper() == PASSWORD_PLACEHOLDER.upper():
            return False, "password_weak"
        if not self._write_password_to_yaml(new):
            return False, "write_failed"
        # 同步内存配置，使后续登录立即使用新密码（重启后由 yaml 生效）
        self.cfg.setdefault("auth", {})["console_password"] = new
        return True, ""

    def _write_password_to_yaml(self, password: str) -> bool:
        """原地替换 config.yaml 中 auth.console_password 行，保留缩进与行内注释。"""
        try:
            path = Path(self.config_path)
            text = path.read_text(encoding="utf-8")
            quoted = json.dumps(password, ensure_ascii=False)
            pattern = re.compile(
                r'(?m)^(\s*console_password\s*:\s*)(?:"[^"]*"|\'[^\']*\'|[^\s#]*)([ \t]*(?:#.*)?)$')
            new_text, n = pattern.subn(lambda m: m.group(1) + quoted + m.group(2), text, count=1)
            if n != 1:
                return False
            path.write_text(new_text, encoding="utf-8")
            return True
        except Exception:
            return False

    def _new_session(self, account_id: str) -> str:
        token = random_token(32)
        self.store.execute(
            "INSERT INTO sessions(id,account_id,token_sha256,created_at,expires_at) VALUES(?,?,?,?,?)",
            (random_token(12), account_id, sha256(token.encode()), now_ts(),
             now_ts() + int(get(self.cfg, "auth.session_ttl_seconds", 43200))),
        )
        return token

    def account_by_session(self, token: str):
        if not token:
            return None
        row = self.store.one(
            "SELECT a.* FROM sessions s JOIN accounts a ON a.id=s.account_id "
            "WHERE s.token_sha256=? AND s.expires_at>? AND s.revoked_at IS NULL",
            (sha256(token.encode()), now_ts()))
        return dict(row) if row else None

    def logout(self, token: str):
        self.store.execute("UPDATE sessions SET revoked_at=? WHERE token_sha256=?",
                           (now_ts(), sha256(token.encode())))

    # ---- settings ----
    def get_settings(self) -> Dict[str, Any]:
        keys = ["difficulty", "ip_monitor_level", "proxy_monitor_level",
                "allow_proxy_direct", "allow_vpn_direct", "otp_ttl_seconds", "api_base_url"]
        return {k: self.store.get_setting(k) for k in keys}

    def update_settings(self, values: Dict[str, Any]) -> Tuple[bool, Dict[str, str]]:
        errors: Dict[str, str] = {}
        limits = {
            "difficulty": (1, 10), "ip_monitor_level": (0, 10),
            "proxy_monitor_level": (0, 10), "otp_ttl_seconds": (15, 300),
        }
        for k, v in values.items():
            if k in limits:
                lo, hi = limits[k]
                if not isinstance(v, int) or not lo <= v <= hi:
                    errors[k] = f"must be {lo}-{hi}"
            elif k in ("allow_proxy_direct", "allow_vpn_direct"):
                if not isinstance(v, bool):
                    errors[k] = "must be bool"
            elif k == "api_base_url":
                if not (isinstance(v, str) and v.startswith(("http://", "https://"))):
                    errors[k] = "must be URL"
        if errors:
            return False, errors
        for k, v in values.items():
            self.store.set_setting(k, v)
        return True, {}
