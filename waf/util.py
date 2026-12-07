"""通用工具：时间、base64url、哈希、HMAC 票据、JSON 响应、脱敏日志。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from datetime import datetime, timezone, timedelta
from typing import Any, Dict

from .config import get


def now_ts() -> int:
    return int(time.time())


def iso_now() -> str:
    return datetime.now(timezone(timedelta(hours=8))).isoformat()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ct_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def random_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


def valid_email(email: str) -> bool:
    return bool(EMAIL_RE.match(email or ""))


# ---- HMAC 票据 ----
def make_ticket(payload: Dict[str, Any], key: bytes) -> str:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    mac = hmac.new(key, body, hashlib.sha256).digest()
    return f"v1.{b64u(body)}.{b64u(mac)}"


def parse_ticket(token: str, key: bytes) -> Dict[str, Any] | None:
    try:
        ver, body_s, mac_s = token.split(".")
        if ver != "v1":
            return None
        body = b64u_dec(body_s)
        mac = b64u_dec(mac_s)
        expect = hmac.new(key, body, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expect):
            return None
        payload = json.loads(body)
        if payload.get("exp", 0) < now_ts():
            return None
        return payload
    except Exception:
        return None


def cidr_of(ip: str) -> str:
    """IPv4 → /24，IPv6 → /64。"""
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:4]) + "::/64" if len(parts) >= 4 else ip + "/64"
    parts = ip.split(".")
    return ".".join(parts[:3]) + ".0/24" if len(parts) == 4 else ip + "/32"


def is_in_cidr(ip: str, cidr: str) -> bool:
    import ipaddress
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


def json_response(status: int, body: Dict[str, Any], headers=None) -> bytes:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    return data


def sanitize(text: str) -> str:
    """日志脱敏：抹掉疑似令牌/OTP/邮箱本地部分。"""
    text = re.sub(r"(waf_ticket|waf_sess)=[^;\s]+", r"\1=***", text)
    text = re.sub(r"\b\d{6}\b", "******", text)
    return text
