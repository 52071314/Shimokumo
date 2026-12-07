"""九段请求处理流水线：可信代理剥 XFF → IP 评级 → 代理判定 → 策略合成。

严格遵循 skill references/architecture.md 与 control-panel.md：
- 真实客户端 IP 只从已配置 trusted_proxies 链从右往左剥离
- ip_purity / proxy_purity 为 0–100 加权评分
- effective = max(configured_level, observed)，Level N+ 语义
- 难度/等级/allow_* 开关合成 PASS / CHALLENGE / BLOCK
"""
from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional

from .config import get
from .util import cidr_of

# 离线情报库（自建观测 + 已知段，不接入未授权第三方扫描数据）
DATACENTER_ASN = {64512, 65534, 13335, 15169, 16509, 14061, 9009, 12876, 24940, 16276}
DATACENTER_PREFIXES = [
    "3.0.0.0/8", "13.0.0.0/8", "18.0.0.0/8", "34.0.0.0/8",
    "104.0.0.0/8", "172.16.0.0/12", "198.51.100.0/24",
]
VPN_PREFIXES = ["10.8.0.0/16", "45.83.0.0/16", "185.156.0.0/16"]


def client_ip(remote_addr: str, xff: str, trusted: List[str]) -> str:
    """从右往左剥 XFF：只有来自可信代理时才采信 XFF 链。"""
    if not _in_any(remote_addr, trusted):
        return remote_addr
    if not xff:
        return remote_addr
    chain = [x.strip() for x in xff.split(",") if x.strip()]
    # 从右往左，跳过所有可信代理，取最右侧不可信地址
    for ip in reversed(chain):
        if not _in_any(ip, trusted):
            return ip
    return chain[0] if chain else remote_addr


def _in_any(ip: str, nets: List[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        for n in nets:
            try:
                if addr in ipaddress.ip_network(n, strict=False):
                    return True
            except ValueError:
                continue
    except ValueError:
        return False
    return False


def ip_purity(ip: str, fail_rate: float = 0.0, blocks: int = 0) -> int:
    score = 100
    if _in_any(ip, DATACENTER_PREFIXES):
        score -= 60
    if _in_any(ip, VPN_PREFIXES):
        score -= 55
    if fail_rate > 0.30:
        score -= min(40, 25 + int((fail_rate - 0.30) * 100) * 5)
    if blocks > 50:
        score -= 15
    return max(0, min(100, score))


def proxy_purity(headers: Dict[str, str], ip: str, ua_switch: int = 0) -> int:
    """代理/VPN 纯净度：只惩罚明确的自动化/代理特征，不误伤正常浏览器。

    关键：缺 Accept-Language / Sec-CH-UA 只是「信息不足」，不扣分（很多正常
    浏览器/WebView 也会省略），只有命中已知客户端指纹才重扣。这样保证正常
    用户达到 100 分、进入 CHALLENGE 而非 BLOCK；真正自动化工具才被重判。
    """
    score = 100
    ua = headers.get("user-agent", "")
    low = ua.lower()
    # 明确的自动化/脚本客户端特征（高置信度）
    if any(k in low for k in ("python-requests", "curl/", "go-http-client",
                              "wget/", "scrapy", "httpie", "aiohttp")):
        score -= 60
    if "headlesschrome" in low or "phantomjs" in low:
        score -= 45
    if ua_switch >= 5:
        score -= 20
    if _in_any(ip, VPN_PREFIXES):
        score -= 15
    return max(0, min(100, score))


def level_of(purity: int) -> int:
    return max(0, min(10, round((100 - purity) / 10)))


def decide(cfg: Dict[str, Any], ip: str, headers: Dict[str, str],
           fail_rate: float = 0.0, blocks: int = 0, ua_switch: int = 0) -> Dict[str, Any]:
    """合成决策。返回 action / rule / 两个纯净度 / 有效等级。"""
    ip_p = ip_purity(ip, fail_rate, blocks)
    proxy_p = proxy_purity(headers, ip, ua_switch)
    ip_level = max(int(get(cfg, "waf.ip_monitor_level", 6)), level_of(ip_p))
    proxy_level = max(int(get(cfg, "waf.proxy_monitor_level", 6)), level_of(proxy_p))
    effective = max(ip_level, proxy_level)
    allow_proxy = bool(get(cfg, "waf.allow_proxy_direct", False))
    allow_vpn = bool(get(cfg, "waf.allow_vpn_direct", False))
    is_proxy = proxy_level >= 6
    is_vpn = _in_any(ip, VPN_PREFIXES)

    rule = ""
    action = "PASS"
    if is_proxy and not allow_proxy and proxy_level >= 8:
        action, rule = "BLOCK", "proxy_direct_denied"
    elif is_vpn and not allow_vpn and proxy_level >= 8:
        action, rule = "BLOCK", "vpn_direct_denied"
    elif effective >= 6:
        action, rule = "CHALLENGE", "high_risk_network"
    elif effective >= 3:
        action, rule = "CHALLENGE", "elevated_risk"
    else:
        action, rule = "PASS", "clean"

    if ip_p < 20 or proxy_p < 20:
        action, rule = "BLOCK", rule or "very_low_purity"

    return {
        "action": action, "rule": rule,
        "ip_purity": ip_p, "proxy_purity": proxy_p,
        "ip_level": ip_level, "proxy_level": proxy_level,
        "effective_level": effective, "ip_cidr": cidr_of(ip),
        "difficulty": int(get(cfg, "waf.difficulty", 10)),
    }
