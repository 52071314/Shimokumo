"""WAF HTTP 服务端 —— 纯标准库 http.server（ThreadingHTTPServer），无 venv 依赖。

对外接口：
  GET  /challenge/issue   POST /challenge/verify   GET /decision
  GET  /challenge         挑战页（Groth16 JS prover）
  GET  /console/auth/status   POST /console/auth/login, /logout, /change-password
  GET|PUT /console/settings  GET /console/records[.csv]  POST /console/assets
  GET  /console/sites  GET /console/meta  POST /console/wx/bind
  /console/*  控制台页面；/integrations/* 接入代码；/static/* 素材
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, unquote
from typing import Any, Dict, Tuple

from .config import load_config, get, project_root
from .store import Store
from .util import (now_ts, iso_now, sha256, b64u, make_ticket, parse_ticket,
                   valid_email, cidr_of, json_response, sanitize)
from .pipeline import decide, client_ip
from .challenge import ChallengeService
from .console import ConsoleService
from .integrations_gen import regenerate

ROOT = project_root()
CFG = load_config(ROOT / "config.yaml")

# 站点密钥（从 secrets 读取）
_skey_file = ROOT / "secrets" / "site_key.txt"
SITE_KEY = _skey_file.read_text().strip() if _skey_file.exists() else "pk_live_unknown"
_ticket_file = ROOT / "secrets" / "ticket.key"
TICKET_KEY = _ticket_file.read_bytes() if _ticket_file.exists() else hashlib.sha256(b"dev").digest()

STORE = Store(str(get(CFG, "store.dsn", str(ROOT / "data" / "waf.db"))).replace(
    "/var/lib/waf/waf.db", str(ROOT / "data" / "waf.db")))
CHALLENGES = ChallengeService(CFG, STORE, str(ROOT / "keys" / "groth16_vk.json"))
CONSOLE = ConsoleService(CFG, STORE)


class Handler(BaseHTTPRequestHandler):
    server_version = "Groth16WAF/1.0"

    def log_message(self, fmt, *args):
        print("[HTTP] " + sanitize(fmt % args), flush=True)

    # ---- helpers ----
    def _json(self, status: int, body: Dict[str, Any], headers: Dict[str, str] | None = None):
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _send_file(self, path: Path, ctype: str, cache=False):
        if not path.is_file():
            self.send_error(404); return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "public,max-age=300" if cache else "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> Dict[str, Any]:
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n <= 0 or n > 2 * 1024 * 1024:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def _cookies(self) -> Dict[str, str]:
        out = {}
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.strip().split("=", 1)
                out[k] = v
        return out

    def _session(self):
        token = self._cookies().get("waf_sess", "")
        if not token:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                token = auth[7:].strip()
        return CONSOLE.account_by_session(token)

    def _require_session(self) -> bool:
        if self._session() is None:
            self._json(401, {"error": "unauthorized", "message": "请先登录"})
            return False
        return True

    def _client_ip(self) -> str:
        trusted = get(CFG, "api.trusted_proxies", ["127.0.0.1/32"]) or []
        return client_ip(self.client_address[0], self.headers.get("X-Forwarded-For", ""), trusted)

    def _headers_dict(self) -> Dict[str, str]:
        return {k.lower(): v for k, v in self.headers.items()}

    def _site_key_ok(self) -> bool:
        supplied = self.headers.get("X-WAF-Site-Key", "")
        import hmac
        return hmac.compare_digest(sha256(supplied.encode()), sha256(SITE_KEY.encode()))

    def _check_site_key(self) -> bool:
        if not self._site_key_ok():
            self._json(403, {"error": "site_key_invalid", "message": "站点密钥无效"})
            return False
        return True

    # ---- routing ----
    def do_GET(self):
        u = urlparse(self.path)
        path = u.path
        q = parse_qs(u.query)
        if path == "/decision":
            return self._decision(q)
        if path == "/challenge/issue":
            return self._issue(q)
        if path == "/challenge":
            return self._send_file(ROOT / "public" / "challenge.html", "text/html; charset=utf-8")
        if path.startswith("/integrations/"):
            name = path.split("/")[-1]
            if name in ("waf.js", "waf.json", "waf.php", "waf.html", "waf.htaccess"):
                ct = {"waf.js": "application/javascript", "waf.json": "application/json",
                      "waf.php": "text/plain", "waf.html": "text/html",
                      "waf.htaccess": "text/plain"}[name]
                return self._send_file(ROOT / "integrations" / name, ct + "; charset=utf-8")
        if path.startswith("/js/"):
            name = path.split("/")[-1]
            return self._send_file(ROOT / "public" / "js" / name, "application/javascript; charset=utf-8")
        if path.startswith("/static/"):
            name = path.split("/")[-1]
            _ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
            _ct = {"gif": "image/gif", "png": "image/png", "jpg": "image/jpeg",
                   "jpeg": "image/jpeg", "webp": "image/webp", "svg": "image/svg+xml",
                   "css": "text/css", "js": "application/javascript"}.get(_ext, "application/octet-stream")
            return self._send_file(ROOT / "public" / "static" / name, _ct)
        if path == "/keys/groth16_pk.json":
            return self._send_file(ROOT / "keys" / "groth16_pk.json", "application/json")
        if path == "/console/settings":
            if not self._require_session(): return
            return self._json(200, CONSOLE.get_settings())
        if path == "/console/records":
            if not self._require_session(): return
            action = q.get("action", [None])[0]; cidr = q.get("cidr", [None])[0]
            before = q.get("before_id", [None])[0]
            rows = STORE.decisions(action, cidr, 50, int(before) if before else None)
            return self._json(200, {"rows": [self._row_dict(r) for r in rows]})
        if path == "/console/records.csv":
            if not self._require_session(): return
            return self._csv()
        if path == "/console/sites":
            if not self._require_session(): return
            return self._json(200, {"sites": [{"host": get(CFG, "api.site_host", ""),
                "site_key_masked": SITE_KEY[:8] + "***" + SITE_KEY[-4:],
                "api_base": get(CFG, "api.base_url", "")}]})
        if path == "/console/meta":
            return self._json(200, {"difficulty_range": [1, 10], "level_range": [0, 10],
                "default_difficulty": 10, "default_level": 6,
                "api_base": CONSOLE.get_settings().get("api_base_url")})
        if path == "/console/auth/status":
            return self._json(200, {"username": CONSOLE.console_username(),
                "password_configured": CONSOLE.password_configured()})
        if path == "/console/overview":
            if not self._require_session(): return
            return self._json(200, STORE.overview())
        if path in ("/console", "/console/", "/console/login", "/console/register"):
            return self._console_page(path)
        self.send_error(404)

    def do_POST(self):
        path = urlparse(self.path).path
        body = self._body()
        if path == "/challenge/verify":
            return self._verify(body)
        if path == "/console/auth/login":
            ok, err, sess = CONSOLE.login(body.get("username", ""), body.get("password", ""))
            if not ok:
                code = {"password_not_configured": 503, "invalid_credentials": 401}.get(err, 401)
                return self._json(code, {"error": err})
            ttl = int(get(CFG, "auth.session_ttl_seconds", 43200))
            return self._json(200, {"session": sess, "username": CONSOLE.console_username()},
                              {"Set-Cookie": f"waf_sess={sess}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ttl}"})
        if path == "/console/auth/change-password":
            if not self._require_session(): return
            ok, err = CONSOLE.change_password(
                body.get("old_password", ""), body.get("new_password", ""),
                body.get("confirm_password", ""))
            if not ok:
                code = {"password_not_configured": 503, "old_password_invalid": 403,
                        "password_too_short": 422, "password_mismatch": 422,
                        "password_weak": 422, "write_failed": 500}.get(err, 400)
                return self._json(code, {"error": err})
            return self._json(200, {"ok": True})
        if path == "/console/auth/logout":
            CONSOLE.logout(self._cookies().get("waf_sess", ""))
            return self._json(200, {"ok": True}, {"Set-Cookie": "waf_sess=; Path=/; Max-Age=0"})
        if path == "/console/assets":
            if not self._require_session(): return
            return self._json(200, {"ok": True, "note": "素材上传见 multipart 实现"})
        self.send_error(404)

    def do_PUT(self):
        path = urlparse(self.path).path
        if path == "/console/settings":
            if not self._require_session(): return
            body = self._body()
            ok, errors = CONSOLE.update_settings(body)
            if not ok:
                return self._json(422, {"error": "validation_failed", "fields": errors})
            # base_url 改动 → 重新生成四种接入代码
            regen = CONSOLE.get_settings().get("api_base_url")
            if regen:
                CFG.setdefault("api", {})["base_url"] = regen
                regenerate(ROOT, CFG, SITE_KEY)
            return self._json(200, CONSOLE.get_settings())
        self.send_error(404)

    # ---- implementations ----
    def _decision(self, q):
        site = q.get("site", [get(CFG, "api.site_host", "")])[0]
        ip = q.get("ip", [self._client_ip()])[0]
        ua_param = q.get("ua", [None])[0]
        headers = self._headers_dict()
        if ua_param is not None:
            headers["user-agent"] = unquote(ua_param)
        result = decide(CFG, ip, headers)
        ticket = parse_ticket(self._cookies().get("waf_ticket", ""), TICKET_KEY)
        if ticket and ticket.get("site") == site:
            result["action"] = "PASS"; result["rule"] = "valid_ticket"
        mode = get(CFG, "waf.challenge.zkp", True)
        if result["action"] == "CHALLENGE":
            session_id = self._cookies().get("waf_sid") or sha256((ip + site).encode())[:16]
            csr = q.get("csr", ["client-generated-csr-pubkey"])[0]
            ch = CHALLENGES.issue(site, session_id, csr, ip)
            base = get(CFG, "api.base_url", "").rstrip("/")
            result["challenge_url"] = (base + "/challenge?cid=" + ch["challenge_id"] +
                                       "&site=" + site + "&sid=" + session_id)
        self._audit(site, ip, result)
        self._json(200, result)

    def _issue(self, q):
        site = q.get("site", [get(CFG, "api.site_host", "")])[0]
        session_id = q.get("sid", [sha256((self._client_ip() + site).encode())[:16]])[0]
        csr = q.get("csr", ["client-generated-csr-pubkey"])[0]
        if not session_id or not csr:
            return self._json(400, {"error": "bad_request"})
        ch = CHALLENGES.issue(site, session_id, csr, self._client_ip(), q.get("path", [""])[0])
        self._json(200, ch)

    def _verify(self, body):
        ok, err = CHALLENGES.verify(body, self._client_ip())
        if not ok:
            code = {"bad_request": 400, "already_used": 409, "expired": 410,
                    "verify_failed": 422, "rate_limited": 429}.get(err, 422)
            return self._json(code, {"error": err})
        site = body.get("site", get(CFG, "api.site_host", ""))
        payload = {"site": site, "ip_cidr": cidr_of(self._client_ip()),
                   "ua": sha256(self.headers.get("User-Agent", "").encode())[:16],
                   "iat": now_ts(), "exp": now_ts() + int(get(CFG, "waf.ticket_ttl_seconds", 1800)),
                   "lv": 10}
        ticket = make_ticket(payload, TICKET_KEY)
        self._json(200, {"ok": True, "ticket_ttl": get(CFG, "waf.ticket_ttl_seconds", 1800)},
                   {"Set-Cookie": f"waf_ticket={ticket}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age={get(CFG, 'waf.ticket_ttl_seconds', 1800)}"})

    def _otp(self, body, purpose):
        email = body.get("email", "")
        ok, err, ttl = CONSOLE.send_otp(email, purpose, self._client_ip())
        if not ok:
            code = {"bad_email": 400, "cooldown": 429, "hourly_limit": 429,
                    "smtp_failed": 500, "registration_closed": 403}.get(err, 400)
            return self._json(code, {"sent": False, "error": err})
        self._json(200, {"sent": True, "ttl": ttl, "expires_at": now_ts() + ttl})

    def _row_dict(self, r):
        return {k: r[k] for k in r.keys() if k != "detail"}

    def _csv(self):
        rows = STORE.decisions(limit=10000)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["时间", "动作", "站点", "网段", "IP", "ip_purity", "proxy_purity", "命中规则", "耗时ms"])
        for r in rows:
            w.writerow([r["ts"], r["action"], r["site"], r["ip_cidr"], r["ip"],
                        r["ip_purity"], r["proxy_purity"], r["rule"], r["latency_ms"]])
        data = buf.getvalue().encode("utf-8-sig")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition", 'attachment; filename="waf-records.csv"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _audit(self, site, ip, result):
        rec = {"ts": iso_now(), "site": site, "ip": ip, "ip_cidr": cidr_of(ip),
               "asn": None, "ip_purity": result.get("ip_purity"),
               "proxy_purity": result.get("proxy_purity"), "action": result["action"],
               "rule": result.get("rule"), "challenge_mode": "groth16",
               "latency_ms": 0.0, "ua_hash": sha256(self.headers.get("User-Agent", "").encode())[:16]}
        try:
            STORE.add_decision(rec)
        except Exception:
            pass

    def _console_page(self, path):
        # 注册流程已取消：/console/register 同样呈现登录页
        mapping = {"/console/login": "login.html", "/console/register": "login.html"}
        name = mapping.get(path, "console.html")
        self._send_file(ROOT / "waf" / "web" / name, "text/html; charset=utf-8")


def main():
    import sys
    # 确保接入代码与当前配置一致
    regenerate(ROOT, CFG, SITE_KEY)
    port = int(get(CFG, "api.listen_http", 8080))
    httpd = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"[*] Groth16 WAF 已启动: http://0.0.0.0:{port}", flush=True)
    print(f"[*] API 接入位址: {get(CFG, 'api.base_url', '')}", flush=True)
    print(f"[*] Groth16 挑战: rounds={CHALLENGES.rounds} difficulty={CHALLENGES.difficulty}", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()


if __name__ == "__main__":
    main()
