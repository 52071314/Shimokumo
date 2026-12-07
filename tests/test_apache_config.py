#!/usr/bin/env python3
"""Apache 2.4+ 前置配置静态自检。

在没有安装 Apache 的环境里，也能验证 deploy/apache/waf.conf 与 integrations/waf.htaccess：
  1. 容器标签（VirtualHost / IfModule / Location）正确配对、无嵌套错乱
  2. 所有指令均为 Apache 2.4 基线指令（白名单核对）
  3. 未使用 Apache 2.2 专有/废弃指令（Order/Allow/Deny/NameVirtualHost）
  4. 未使用 2.4.10+ 才有的 %{REMOTE_ADDR}s 语法（保证 2.4.0 起可用）
  5. 关键安全指令齐备（TLS、XFF 覆盖、反代目标、防伪造头清理）

用法：python3 tests/test_apache_config.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CONF = ROOT / "deploy" / "apache" / "waf.conf"
HTACCESS = ROOT / "integrations" / "waf.htaccess"

# Apache 2.4 基线指令白名单（含 mod_ssl/proxy/headers/rewrite/setenvif 常用项）
APACHE24_DIRECTIVES = {
    "ServerName", "ServerAlias", "ServerAdmin", "VirtualHost", "RewriteEngine",
    "RewriteCond", "RewriteRule", "SSLEngine", "SSLCertificateFile", "SSLCertificateKeyFile",
    "SSLProtocol", "SSLCipherSuite", "SSLHonorCipherOrder", "SSLCompression", "SSLSessionTickets",
    "IfModule", "Protocols", "LimitRequestBody", "SetEnvIf", "RequestHeader", "Header",
    "Location", "ProxyPreserveHost", "ProxyPass", "ProxyPassReverse", "ProxyTimeout",
    "ErrorLog", "CustomLog", "LogLevel",
}
# Apache 2.2 专有/废弃指令（出现即视为不兼容 2.4+ 目标）
APACHE22_ONLY = {"Order", "Allow", "Deny", "NameVirtualHost", "Satisfy"}
# 2.4.10+ 才支持的 server-variable 取值语法
NEW_SYNTAX = re.compile(r"%\\{(REMOTE_ADDR|HTTPS)\\}s")


def strip_comments(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def check_tags(text: str) -> list[str]:
    """检查 <Tag ...> 与 </Tag> 配对。"""
    errors: list[str] = []
    stack: list[str] = []
    for m in re.finditer(r"</?([A-Za-z][\w]+)[^>]*>", text):
        token = m.group(0)
        name = m.group(1)
        if token.startswith("</"):
            if not stack or stack[-1] != name:
                errors.append(f"闭合标签 </{name}> 与栈顶 {stack[-1] if stack else '空'} 不匹配")
            else:
                stack.pop()
        else:
            # Apache 配置无 XML 自闭合标签；<Location /static/> 中的 / 属于路径而非自闭合
            stack.append(name)
    if stack:
        errors.append(f"未闭合标签: {stack}")
    return errors


def directive_names(text: str) -> set[str]:
    names = set()
    for line in strip_comments(text).splitlines():
        s = line.strip()
        if not s or s.startswith("<") or s.startswith(">"):
            continue
        first = s.split()[0]
        if first.isalpha():
            names.add(first)
    return names


def main() -> int:
    errors: list[str] = []
    if not CONF.is_file():
        print(f"[FAIL] 缺少 {CONF}")
        return 1
    text = CONF.read_text(encoding="utf-8")

    # 1. 标签配对（先去注释，避免注释里的示例标签干扰）
    for label, path in (("waf.conf", CONF), ("waf.htaccess", HTACCESS)):
        if path.is_file():
            for e in check_tags(strip_comments(path.read_text(encoding="utf-8"))):
                errors.append(f"{label}: {e}")

    body = strip_comments(text)
    names = directive_names(text)

    # 2. 指令白名单
    unknown = names - APACHE24_DIRECTIVES
    if unknown:
        errors.append(f"未在 2.4 白名单中的指令: {sorted(unknown)}")

    # 3. 2.2 专有指令
    legacy = names & APACHE22_ONLY
    if legacy:
        errors.append(f"使用了 Apache 2.2 专有/废弃指令: {sorted(legacy)}")

    # 4. 2.4.10+ 语法（会破坏 2.4.0~2.4.9 兼容）
    if NEW_SYNTAX.search(body):
        errors.append("使用了 %{VAR}s（2.4.10+）语法，破坏 2.4.0~2.4.9 兼容")

    # 5. 关键安全指令
    required = {
        "TLS 终止": "SSLEngine on" in body,
        "XFF 覆盖": "RequestHeader set X-Forwarded-For" in body,
        "X-Real-IP 覆盖": "RequestHeader set X-Real-IP" in body,
        "防伪造头清理": "RequestHeader unset Forwarded" in body,
        "反代到后端": "ProxyPass" in body and "127.0.0.1:8080" in body,
        "SetEnvIf 真实 IP": "SetEnvIf Remote_Addr" in body,
        "HTTP→HTTPS 308": "R=308" in body,
        "2.4.17+ HTTP/2 隔离": "<IfModule mod_http2.c>" in body,
    }
    for label, ok in required.items():
        if not ok:
            errors.append(f"缺少关键配置: {label}")

    # 6. .htaccess 体积与关键逻辑
    if HTACCESS.is_file():
        ht = HTACCESS.read_text(encoding="utf-8")
        if "waf_ticket" not in ht:
            errors.append("waf.htaccess 缺少 waf_ticket 票据判定")
        if "RewriteEngine On" not in ht:
            errors.append("waf.htaccess 缺少 RewriteEngine On")
        if "__BASE__" in ht or "__SITE__" in ht:
            errors.append("waf.htaccess 仍含 __BASE__/__SITE__ 模板占位符，未由生成器派生")

    print("=== Apache 2.4+ 配置自检 ===")
    print(f"配置文件: {CONF.relative_to(ROOT)}")
    print(f"指令数: {len(names)}")
    for e in errors:
        print(f"[FAIL] {e}")
    if errors:
        print(f"结果: 失败（{len(errors)} 项）")
        return 1
    print("[✓] 标签配对正确")
    print("[✓] 指令均为 Apache 2.4 基线指令")
    print("[✓] 无 2.2 废弃指令、无 2.4.10+ 专有语法（兼容 2.4.0 起全系）")
    print("[✓] 关键安全指令齐备")
    print("结果: 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
