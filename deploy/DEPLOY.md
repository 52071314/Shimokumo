# Groth16 WAF 全平台部署指南

本工程为**纯 Python 标准库**实现，**无需 venv**，直接 `python3 start.py` 即可运行。
支持：Linux、Windows Server、macOS Server、FreeBSD、UNIX（通用）、Oracle 系（Oracle Linux / Solaris）。
前置反向代理可用 **nginx** 或 **Apache HTTP Server 2.4 及以上全部版本**（含 2.4.x、2.6+），详见下文「Apache 2.4+ 前置」。

## 通用前置（所有平台）

1. 域名 A/AAAA 指向 WAF 主机；源站只接受 WAF 出口 IP（IP 白名单）。
2. 443 证书可用；证书/私钥路径写入 `config.yaml` 的 `tls` 段。
3. **时间同步必须开启**（挑战 TTL 依赖准确时钟，偏差 >5 秒会大量误判）。
4. 磁盘 ≥20 GB；内存 ≥1 GB（PoS 不占服务端；Groth16 证明在浏览器端）。
5. 修改 `config.yaml`：
   - `api.base_url`：接入地址（默认域名，可带路径前缀）—— 所有接入代码由此派生。
   - `auth.console_username`：控制台账户名（默认 `administrator`）；`auth.console_password`：**必须自行设置的强密码**，默认 `CHANGE_ME` 会拒绝登录。
   - `smtp.*`：真实 SMTP 凭据（仅供 OTP 等其它用途；控制台登录已改为用户名+密码，不再依赖邮件）。
6. 生产环境必做可信设置：`python3 scripts/setup_groth16.py --rounds 8 --out keys/`，
   然后**安全删除** `keys/TOXIC_WASTE_DO_NOT_SHIP.txt`。
7. 启动后访问 `http://<host>:8080/console/login`，用账户名 `administrator` + 在 yaml 中设置的密码登录（无需注册）。登录后可在「账户安全」页修改密码（写回 config.yaml）。

## Apache 2.4+ 前置（TLS 终止 + 反代，nginx 之外可选）

可用于任意系统（Linux / Windows / macOS / FreeBSD / UNIX / Oracle）。Apache 只做 TLS 终止与转发，
验证逻辑全在后端 WAF 进程。配置见 `deploy/apache/waf.conf`，逐步说明见 `deploy/apache/README.md`。

```bash
# 1. 启用模块（Apache 2.4 全系自带）
sudo a2enmod ssl proxy proxy_http headers rewrite setenvif   # Debian/Ubuntu
# RHEL/Oracle 系：确认 httpd.conf 的 LoadModule 已启用同名模块

# 2. 放置配置（按系统选路径）
sudo cp deploy/apache/waf.conf /etc/apache2/sites-available/waf.conf   # Debian/Ubuntu
# 或: sudo cp deploy/apache/waf.conf /etc/httpd/conf.d/waf.conf        # RHEL/Oracle

# 3. 改占位值：ServerName / SSLCertificate* / 日志路径（与 config.yaml 对齐），然后校验
sudo apachectl configtest          # 必须输出 Syntax OK
sudo a2ensite waf && sudo systemctl reload apache2          # Debian/Ubuntu
# 或: sudo systemctl reload httpd                            # RHEL/Oracle
```

要点：
- **版本兼容**：配置只用 Apache 2.4 基线指令；真实 IP 用 `SetEnvIf`+`%{VAR}e`（不依赖 2.4.10+ 的 `%{REMOTE_ADDR}s`）；HTTP/2 段落在 2.4.17+ 才生效，低版本自动跳过；2.6+ 向前兼容。Apache 2.2 不支持。
- **XFF 覆盖防伪造**：`RequestHeader set` 覆盖 X-Forwarded-For/X-Real-IP 并清除 Forwarded/CF-Connecting-IP/True-Client-IP，配合后端 `api.trusted_proxies=127.0.0.1`。
- **后端端口**：默认反代到 `http://127.0.0.1:8080`（`start.py` 实际监听）。若后端改到 8443，按 `waf.conf` 内注释开启 `SSLProxyEngine` 并改目标。
- 站点接入无需专用代码：现有 JS/JSON/PHP/HTML 四种接入代码在 Apache 上均可直接使用（见 `deploy/apache/README.md`）。

## Linux（systemd）

```bash
install -d -m 0750 /opt/groth16-waf /var/lib/waf /var/log/waf
cp -r . /opt/groth16-waf
install -m 0640 config.yaml /opt/groth16-waf/config.yaml
# 服务单元
cp deploy/linux/waf.service /etc/systemd/system/waf.service
systemctl daemon-reload && systemctl enable --now waf
# nginx 前置做 TLS
cp deploy/nginx.conf /etc/nginx/conf.d/waf.conf && nginx -t && systemctl reload nginx
# 防火墙
firewall-cmd --permanent --add-service=https && firewall-cmd --reload   # 或 ufw allow 443/tcp
# 日志轮转
cp deploy/waf.logrotate /etc/logrotate.d/waf
```
要点：`waf.service` 内 `User=waf`、`NoNewPrivileges=true`、`ProtectSystem=strict`、
`ReadWritePaths=/var/lib/waf /var/log/waf`。

## Windows Server

```powershell
New-Item -ItemType Directory -Force C:\waf\conf, C:\waf\data
Copy-Item -Recurse . C:\waf
# NSSM 服务化（推荐）；或用内建 sc.exe + pythonw
nssm install WAF "C:\Python311\python.exe" "C:\waf\start.py"
nssm set WAF AppDirectory C:\waf
nssm start WAF
# 防火墙
New-NetFirewallRule -DisplayName "WAF HTTPS" -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow
```
要点：目录 ACL 只给服务账号与 Administrators；IIS ARR 前置时关闭默认 XFF 透传；
证书导入"本地计算机\个人"或直接用文件路径；服务账号用专用低权限账户。
`config.yaml` 的 `store.dsn` 改为 `C:\waf\data\waf.db`。

## macOS Server

```bash
sudo install -d -m 0750 -o root -g wheel /usr/local/etc/groth16-waf /usr/local/var/waf
cp -r . /usr/local/etc/groth16-waf
sudo cp deploy/macos/com.example.waf.plist /Library/LaunchDaemons/
sudo launchctl load -w /Library/LaunchDaemons/com.example.waf.plist
# 端口 <1024 用 pf 转发到 8080，进程以普通用户跑
```
要点：launchd `KeepAlive` 用 `{SuccessfulExit:false}`；SIP 下不要改 `/System`；
`pf` 规则改完 `pfctl -f` 重载。macOS 13+ 已移除 Server 应用，LaunchDaemon 方式仍可用。

## FreeBSD

```bash
install -d -m 0750 /usr/local/etc/groth16-waf /var/db/waf
cp -r . /usr/local/etc/groth16-waf
install -m 0555 deploy/freebsd/waf /usr/local/etc/rc.d/waf
sysrc waf_enable=YES
service waf start
# pf 放行
cat >> /etc/pf.conf <<'EOF'
pass in proto tcp to port { 80 443 }
rdr pass on em0 proto tcp to port 443 -> 127.0.0.1 port 8080
EOF
pfctl -f /etc/pf.conf && pfctl -e
```
要点：`/usr/local` 与基础系统分离，脚本别写 `/usr/bin/env bash`（默认无 bash）；
`pf` 与 `ipfw` 不要同时启用；`newsyslog` 配日志轮转。

## UNIX（通用）

无 systemd/launchd 时，用 `nohup`/`daemon` 或自写 init 脚本：

```sh
cd /opt/groth16-waf
nohup python3 start.py >> /var/log/waf/stdout.log 2>&1 &
echo $! > /var/run/waf.pid
# 停止：kill $(cat /var/run/waf.pid)
```
要点：用绝对路径的 Python；`config.yaml` 的 `store.dsn` 用可写目录；
日志交给 syslog/newsyslog。

## Oracle 系

**Oracle Linux**（RHEL 同源）：
```bash
sudo dnf install -y nginx policycoreutils-python-utils
sudo semanage port -a -t http_port_t -p tcp 8080   # SELinux 放行非标端口
sudo firewall-cmd --permanent --add-service=https && sudo firewall-cmd --reload
sudo cp deploy/linux/waf.service /etc/systemd/system/waf.service
sudo systemctl enable --now waf
```
要点：SELinux 会拦非标端口和写 `/var/lib`，用 `semanage fcontext` 加标签。

**Solaris 11**：
```bash
cp deploy/oracle/waf-smf.xml /tmp/waf-smf.xml
svccfg import /tmp/waf-smf.xml
svcadm enable network/waf
ipf -E && echo "pass in from any to any port = 443" >> /etc/ipf/ipf.conf && ipf -f /etc/ipf/ipf.conf
```
要点：Solaris 默认 `PATH` 不含 `/usr/bin`，SMF 的 `exec_method` 写 Python 绝对路径；
`/usr/bin/bash` 可能不存在，脚本用 `/bin/sh`；`svcprop` 改环境变量后要 `svcadm restart`。

## 证书 / 日志 / 回滚

- 证书：文件路径 + 每日重载，不用 ACME 插件抢 80 端口。
- 日志：审计 JSON 一行一条；敏感项（OTP/site_key/ticket/Cookie）脱敏。
- 回滚：保留上一版配置 `config.yaml.bak.<ts>`；回滚三步 = 停服务 → 换配置/代码 → 起服务 + `check_waf_config.py` 校验。
- 变更 `api.base_url` 需提前告知站点方：保存设置时会自动重新生成五种接入代码（含 Apache `.htaccess`）。
- 变更 `auth.console_password` 后需用新密码重新登录；可通过控制台「账户安全」页修改，写回 config.yaml 立即生效。

## 无 venv 说明

`start.py` 仅用 Python 标准库（http.server / sqlite3 / smtplib / hashlib / hmac / secrets 等）。
配置解析优先用 PyYAML，缺失时自动回退到内置 YAML 子集解析器 —— 因此即使纯净 Python 环境
也能直接 `python3 start.py`。Groth16 数学全为纯 Python 自实现，不依赖任何第三方密码库。
