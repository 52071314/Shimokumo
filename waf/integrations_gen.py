"""根据 config.yaml 的 api.base_url 与站点密钥生成四种接入代码。

每个文件都带一个 JSON 配置块（console 的「接入」页据此渲染），改 base_url 后
调用 regenerate() 即可全量刷新，避免硬编码域名。
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict


def render_all(project_root: Path, cfg: Dict[str, Any], site_key: str) -> Dict[str, str]:
    base = str(cfg.get("api", {}).get("base_url", "")).rstrip("/")
    site = str(cfg.get("api", {}).get("site_host", ""))
    out: Dict[str, str] = {}

    # ---- waf.js ----
    out["waf.js"] = f"""/* WAF 站点接入脚本 · base={base} · 无第三方依赖 */
(function () {{
  "use strict";
  var s = document.currentScript;
  if (!s) return;
  var BASE = (s.dataset.wafBase || "{base}").replace(/\\/$/, "");
  var SITE_KEY = s.dataset.siteKey || "{site_key}";
  var MODE = s.dataset.mode || "iframe";
  var TIMEOUT = parseInt(s.dataset.timeout || "7000", 10);
  var FAIL_OPEN = (s.dataset.failOpen || "1") !== "0";
  var HAD = /(?:^|;)\\s*waf_ticket=/.test(document.cookie);

  function report(kind, detail) {{
    try {{ var b = JSON.stringify({{site:location.hostname,kind:kind,detail:detail}});
      if (navigator.sendBeacon) navigator.sendBeacon(BASE+"/telemetry", new Blob([b],{{type:"application/json"}})); }} catch(e){{}}
  }}
  function openChallenge(url) {{
    if (MODE === "redirect") {{ location.href = url; return; }}
    var mask = document.createElement("div");
    mask.style.cssText="position:fixed;inset:0;z-index:2147483646;background:rgba(6,8,12,.9);display:grid;place-items:center";
    var f = document.createElement("iframe");
    f.src=url; f.title="安全验证"; f.setAttribute("sandbox","allow-scripts allow-same-origin allow-forms");
    f.style.cssText="width:min(96vw,480px);height:min(88vh,680px);border:0;border-radius:16px;background:#0b0d10";
    mask.appendChild(f); document.body.appendChild(mask);
    var loaded=false; f.onload=function(){{loaded=true;}};
    setTimeout(function(){{ if(!loaded){{mask.remove();location.href=url;}} }},6000);
    window.addEventListener("message", function on(e){{
      if(e.data && e.data.type==="waf-pass"){{ window.removeEventListener("message",on); mask.remove(); location.reload(); }}
    }});
  }}
  function decide() {{
    var u=BASE+"/decision?site="+encodeURIComponent(location.hostname)+"&path="+encodeURIComponent(location.pathname+location.search)+"&ua="+encodeURIComponent(navigator.userAgent);
    var c=typeof AbortController==="function"?new AbortController():null;
    var t=setTimeout(function(){{if(c)c.abort();}},TIMEOUT);
    fetch(u,{{credentials:"include",cache:"no-store",headers:{{"X-WAF-Site-Key":SITE_KEY}},signal:c?c.signal:undefined}})
      .then(function(r){{clearTimeout(t);if(!r.ok)throw 0;return r.json();}})
      .then(function(d){{
        if(d.action==="PASS"){{report("pass",{{}});return;}}
        if(d.action==="BLOCK"){{location.href=BASE+"/blocked?site="+encodeURIComponent(location.hostname);return;}}
        if(d.action==="CHALLENGE"&&d.challenge_url){{openChallenge(d.challenge_url);return;}}
        if(FAIL_OPEN)report("pass",{{failopen:true}});
      }})
      .catch(function(){{clearTimeout(t);report("fail",{{}});if(!FAIL_OPEN)location.href=BASE+"/blocked?reason=waf_unavailable";}});
  }}
  if(HAD){{report("pass",{{ticket:true}});}}else{{decide();}}
}})();
"""

    # ---- waf.json ----
    out["waf.json"] = json.dumps({
        "waf_base": base, "site": site, "site_key": site_key,
        "endpoints": {
            "challenge_issue": base + "/challenge/issue",
            "challenge_verify": base + "/challenge/verify",
            "decision": base + "/decision",
        },
        "site_key_header": "X-WAF-Site-Key",
        "server_to_server": {
            "ts_header": "X-WAF-Ts", "sig_header": "X-WAF-Sig",
            "sig": "HMAC(site_key_secret, ts|path|sha256(body))", "window_seconds": 300,
        },
        "decision_actions": ["PASS", "CHALLENGE", "BLOCK"],
        "examples": {
            "decision_request": f"GET {base}/decision?site={site}&ip=203.0.113.7&ua=Mozilla%2F5.0",
            "decision_response": {"action": "CHALLENGE", "rule": "high_risk_network",
                                  "ip_purity": 38, "proxy_purity": 21, "difficulty": 10,
                                  "challenge_url": base + "/challenge?cid=..."},
        },
        "groth16": {"scheme": "Groth16", "curve": "BN254/alt_bn128",
                    "public_inputs": ["session_id", "csr_pubkey_x", "csr_pubkey_y",
                                      "challenge_hash", "site_hash", "difficulty", "commitment"]},
    }, ensure_ascii=False, indent=2)

    # ---- waf.php ----
    out["waf.php"] = f"""<?php
// WAF 服务端接入（PHP）· base={base}
// 放在站点入口最前：require __DIR__.'/waf.php';
if (!function_exists('waf_check')) {{
  define('WAF_BASE', '{base}');
  define('WAF_SITE_KEY', '{site_key}');
  define('WAF_TIMEOUT_MS', 800);
  define('WAF_FAIL_OPEN', true); // 与 config api.fail_mode 对应
  function waf_check() {{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $url = WAF_BASE . '/decision?site=' . urlencode($_SERVER['HTTP_HOST'] ?? '{site}')
         . '&ip=' . urlencode($ip) . '&ua=' . urlencode($_SERVER['HTTP_USER_AGENT'] ?? '');
    $ch = curl_init($url);
    curl_setopt_array($ch, [
      CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT_MS => WAF_TIMEOUT_MS,
      CURLOPT_HTTPHEADER => ['X-WAF-Site-Key: ' . WAF_SITE_KEY],
    ]);
    $body = curl_exec($ch); $code = curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    if ($body === false || $code >= 500) {{ return WAF_FAIL_OPEN ? true : false; }}
    $d = json_decode($body, true);
    if (!$d) {{ return WAF_FAIL_OPEN ? true : false; }}
    if (($d['action'] ?? 'PASS') === 'PASS') return true;
    if (($d['action'] ?? '') === 'BLOCK') {{ http_response_code(403); exit('Access denied by WAF.'); }}
    if (($d['action'] ?? '') === 'CHALLENGE') {{
      $url = $d['challenge_url'] ?? (WAF_BASE . '/challenge');
      header('Location: ' . $url, true, 302); exit;
    }}
    return true;
  }}
  waf_check();
}}
"""

    # ---- waf.html ----
    out["waf.html"] = f"""<!-- WAF 静态页接入（无后端 / iframe + postMessage）· base={base} -->
<div id="waf-gate" style="display:none;position:fixed;inset:0;z-index:2147483646;background:rgba(6,8,12,.9);align-items:center;justify-content:center">
  <iframe id="waf-frame" title="安全验证" style="width:min(96vw,480px);height:min(88vh,680px);border:0;border-radius:16px;background:#0b0d10"
    sandbox="allow-scripts allow-same-origin allow-forms"></iframe>
</div>
<noscript><div style="padding:24px;font:16px system-ui">本站启用了安全验证，请开启 JavaScript 后重试，或联系站长。</div></noscript>
<script>
(function(){{
  var BASE="{base}";
  var key="waf_ok_"+location.hostname.replace(/[^a-z0-9]/gi,'');
  if(localStorage.getItem(key)==='1') return;
  var gate=document.getElementById('waf-gate');
  var u=BASE+'/decision?site='+encodeURIComponent(location.hostname)+'&path='+encodeURIComponent(location.pathname);
  fetch(u,{{credentials:'include'}}).then(function(r){{return r.json();}}).then(function(d){{
    if(d.action==='PASS'){{localStorage.setItem(key,'1');return;}}
    if(d.action==='BLOCK'){{document.body.innerHTML='<div style="padding:24px">访问被拒绝</div>';return;}}
    if(d.action==='CHALLENGE'&&d.challenge_url){{
      gate.style.display='flex';
      document.getElementById('waf-frame').src=d.challenge_url;
      var tries=0; var iv=setInterval(function(){{
        if(localStorage.getItem(key)==='1'){{clearInterval(iv);location.reload();}}
        if(++tries>1200){{clearInterval(iv);location.reload();}} // 20 分钟兜底，避免无限加载
      }},1000);
    }}
  }}).catch(function(){{ /* fail-open：网络失败直接放行 */ }});
  window.addEventListener('message',function(e){{
    if(e.data&&e.data.type==='waf-pass'){{localStorage.setItem(key,'1');}}
  }});
}})();
</script>
"""
    # ---- waf.htaccess (Apache 2.4+ 站点接入片段) ----
    # 用占位符替换而非 f-string，避免与 mod_rewrite 的 %{...} 语法冲突
    _htaccess = """# ==============================================================================
# WAF 站点接入（Apache HTTP Server 2.4+）—— 放到受保护站点的 .htaccess 或 vhost
# 适用：Apache 2.4.0 及所有更高版本（含 2.4.x / 2.6+）
# 作用：无有效 waf_ticket Cookie 的请求，强制跳转到 WAF 质询页完成 Groth16 验证
# 依赖模块：mod_rewrite（2.4 自带）；安全头部分需要 mod_headers
# 本文件由 waf-builder 生成，BASE/SITE 由 config.yaml 的 api.base_url 派生。
# ==============================================================================

RewriteEngine On

# 1. 已通过验证（持有有效票据 Cookie）→ 直接放行
RewriteCond %{HTTP_COOKIE} (^|;\\s*)waf_ticket= [NC]
RewriteRule ^ - [L]

# 2. WAF 回调 / 健康探针 / 静态素材 → 放行，避免死循环
RewriteCond %{REQUEST_URI} ^/(waf-callback|waf-health|\\.well-known/) [NC]
RewriteRule ^ - [L]
RewriteCond %{REQUEST_FILENAME} -f
RewriteCond %{REQUEST_URI} \\.(gif|png|jpg|jpeg|css|js|ico|woff2?|svg)$ [NC]
RewriteRule ^ - [L]

# 3. 其余请求 → 302 到 WAF 质询入口，并把原始 URL 带作 redirect 参数
RewriteCond %{HTTP_COOKIE} !(^|;\\s*)waf_ticket= [NC]
RewriteRule ^ __BASE__/challenge?site=__SITE__&redirect=%{REQUEST_SCHEME}://%{HTTP_HOST}%{REQUEST_URI} [R=302,L,QSA]

# 可选加固：安全响应头（需 mod_headers）
<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
    Header always set X-Frame-Options "SAMEORIGIN"
</IfModule>
"""
    out["waf.htaccess"] = _htaccess.replace("__BASE__", base).replace("__SITE__", site)
    return out


def regenerate(project_root: Path, cfg: Dict[str, Any], site_key: str):
    files = render_all(project_root, cfg, site_key)
    integ = project_root / "integrations"
    integ.mkdir(exist_ok=True)
    for name, content in files.items():
        (integ / name).write_text(content, encoding="utf-8")
    return list(files.keys())
