# Apache HTTP Server 2.4+ 前置部署

`waf.conf` 让 **Apache HTTP Server 2.4.0 及所有更高版本**（含 2.4.x、2.6+）作为 WAF 的
TLS 终止 + 反向代理前置，能力等价 `deploy/nginx.conf`。Apache 只负责 TLS 与转发，
人机验证、Groth16 证明、策略判定全部由后端 WAF 进程完成。

## 版本兼容性

| Apache 版本 | 支持 | 说明 |
|---|---|---|
| 2.4.0 – 2.4.9 | ✅ | 配置只用 2.4 基线指令；真实 IP 用 `SetEnvIf`+`%{VAR}e`，不依赖 2.4.10+ 的 `%{REMOTE_ADDR}s` |
| 2.4.10 – 2.4.16 | ✅ | 全部指令可用；HTTP/2 段落因无 `mod_http2` 自动跳过 |
| 2.4.17+ | ✅ | 自动启用 HTTP/2（`Protocols h2 http/1.1`） |
| 2.6+ | ✅ | 未使用任何已废弃指令，向前兼容 |

> Apache 2.2 **不支持**（`RewriteRule` 的 `[QSA]` 组合、`RequestHeader set` 语义与授权模型不同）。
> 本配置明确面向 2.4 及以上。

## 依赖模块

```bash
# Debian / Ubuntu
sudo a2enmod ssl proxy proxy_http headers rewrite setenvif
sudo a2enmod http2        # 2.4.17+ 可选

# RHEL / CentOS / Oracle Linux / Fedora（确认 httpd.conf 中 LoadModule 已启用）
# mod_ssl mod_proxy mod_proxy_http mod_headers mod_rewrite mod_setenvif

# macOS（Homebrew）：确认 httpd.conf 中取消对应 LoadModule 注释
# FreeBSD：/usr/local/etc/apache24/httpd.conf
# Solaris 11：/etc/apache2/2.4/conf.d/
```

## 安装步骤

### Debian / Ubuntu
```bash
sudo cp waf.conf /etc/apache2/sites-available/waf.conf
sudo a2ensite waf
sudo apachectl configtest && sudo systemctl reload apache2
```

### RHEL / CentOS / Oracle Linux
```bash
sudo cp waf.conf /etc/httpd/conf.d/waf.conf
sudo apachectl configtest && sudo systemctl reload httpd
# SELinux 放行非标后端端口（若后端改用 8443）
sudo semanage port -a -t http_port_t -p tcp 8443 || true
```

### Windows Server
```powershell
copy waf.conf "C:\Apache24\conf\extra\httpd-waf.conf"
# 在 httpd.conf 末尾加一行：Include conf/extra/httpd-waf.conf
httpd.exe -t    # 语法校验
# 日志路径改为 C:/Apache24/logs/waf-error.log 等（正斜杠）
```

### macOS / FreeBSD / UNIX
```bash
cp waf.conf <apache配置目录>/extra/httpd-waf.conf
echo 'Include etc/extra/httpd-waf.conf' >> <apache配置目录>/httpd.conf
apachectl configtest && apachectl graceful
```

### Solaris / Oracle 系
```bash
cp waf.conf /etc/apache2/2.4/conf.d/waf.conf
apachectl configtest && svcadm restart apache24
```

## 部署前必须修改

`waf.conf` 中以下值需按实际环境替换（与 `config.yaml` 保持一致）：

| 配置项 | 默认占位 | 需改为 |
|---|---|---|
| `ServerName` / `ServerAlias` | `shop.example.com` | `config.yaml` 的 `api.site_host` 与接入域名 |
| `SSLCertificateFile` | `/etc/waf/tls/fullchain.pem` | 实际证书路径，同 `config.yaml` 的 `tls.cert` |
| `SSLCertificateKeyFile` | `/etc/waf/tls/privkey.pem` | 实际私钥路径，同 `config.yaml` 的 `tls.key` |
| `ErrorLog` / `CustomLog` | `/var/log/apache2/*` | RHEL 系改为 `/var/log/httpd/*` |
| `ProxyPass` 目标 | `http://127.0.0.1:8080/` | 后端 `api.listen_http`；若改到 8443 见文件内注释 |

## 关键安全点

1. **XFF 覆盖防伪造**：`SetEnvIf` 提取 `REMOTE_ADDR` 后用 `RequestHeader set` 覆盖
   `X-Forwarded-For`/`X-Real-IP`，并清掉 `Forwarded`/`CF-Connecting-IP`/`True-Client-IP`。
   后端 `api.trusted_proxies` 只信任 `127.0.0.1`，因此这里必须覆盖而非透传。
2. **Strict-Transport-Security**（可选加固）：在 `<VirtualHost *:443>` 内追加
   `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"`。
3. **时间同步**：OTP 30 秒 TTL 依赖准确时钟，Apache 主机与 WAF 后端都要开 NTP。
4. **源站隔离**：源站只放行 WAF 出口 IP，避免绕过前置直连。

## 校验与排错

```bash
sudo apachectl configtest          # 应输出 Syntax OK
curl -I https://<你的域名>/         # 应 200，且响应头含 Cache-Control（静态资源）
curl -I http://<你的域名>/          # 应 308 → https
tail -f /var/log/apache2/waf-access.log
```

- 出现 `AH00526`：`mod_*` 未加载，回到「依赖模块」启用对应模块。
- 出现 502：后端未启动或 `ProxyPass` 端口错误；确认 `python3 start.py` 正在监听 8080。
- 客户端 IP 判成 127.0.0.1：`SetEnvIf` 未生效或后端 `trusted_proxies` 未含回环地址。

## 站点接入代码

Apache 站点无需特殊接入代码——现有四种接入方式在 Apache 上均可直接使用：

- **JavaScript**（推荐）：页面引入 `integrations/waf.js`，可选 `iframe`/`redirect` 模式；
- **PHP**：入口 `require` `integrations/waf.php`；
- **HTML**：静态页嵌入 `integrations/waf.html`；
- **JSON**：网关/边缘函数按 `integrations/waf.json` 契约对接。

若 WAF 已作为 Apache 前置（本方案），则前置层已完成拦截与转发，站点侧只需保证
`waf_ticket` Cookie 正常透传即可。
