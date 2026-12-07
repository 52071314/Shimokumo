"""SMTP 邮件投递 —— 纯标准库 smtplib，用于 OTP 60 秒/30 秒 TTL 邮件。

发送失败必须返回明确错误（不假装成功），调用方据此返回 smtp_failed。
"""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage
from typing import Dict

from .config import get


def send_otp(cfg: Dict[str, object], to_email: str, code: str, purpose: str, ttl: int = 30) -> None:
    """发送一次性密码邮件；失败抛异常。"""
    host = get(cfg, "smtp.host")
    port = int(get(cfg, "smtp.port", 465))
    tls = get(cfg, "smtp.tls", "implicit")
    username = get(cfg, "smtp.username", "")
    password = get(cfg, "smtp.password", "")
    sender = get(cfg, "smtp.from", "WAF Console <no-reply@example.com>")
    # 只有配置了真实凭据（非占位值）时才尝试 AUTH，避免对无需认证的 SMTP 误发 login
    do_auth = bool(username and password and str(password) not in ("CHANGE_ME", "", "none"))
    timeout = int(get(cfg, "smtp.timeout_seconds", 10))

    subject = "WAF 控制台一次性密码" if purpose == "register" else "WAF 控制台登录验证码"
    purpose_text = "开户验证" if purpose == "register" else "登录验证"
    body = (
        f"您正在进行{purpose_text}。\n\n"
        f"一次性密码：{code}\n\n"
        f"该密码仅在 {ttl} 秒内有效，超时请重新发送。\n"
        f"若非本人操作，请忽略本邮件。\n"
    )
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = sender
    msg["To"] = to_email
    msg.set_content(body)

    if tls == "implicit":
        ctx = ssl.create_default_context()
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx) as s:
            if do_auth:
                s.login(username, password)
            s.send_message(msg)
    elif tls == "starttls":
        ctx = ssl.create_default_context()
        with smtplib.SMTP(host, port, timeout=timeout) as s:
            s.starttls(context=ctx)
            if do_auth:
                s.login(username, password)
            s.send_message(msg)
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as s:
            if do_auth:
                s.login(username, password)
            s.send_message(msg)
