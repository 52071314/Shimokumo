# Groth16 算力消耗型 WAF 工程（Python · 无 venv）

一套**防御侧** Web 应用防火墙：以 **Groth16 零知识证明**做人机验证，浏览器/WebView 每次访问强制高算力计算，
服务端常数时间验证。会话标识与**身份 CSR 公钥显式绑定为公开输入**，从根本上防重放、防跨会话/身份复用；
完全不依赖 Web3 钱包。

## 核心特性

| 能力 | 实现 |
|---|---|
| ZKP 系统 | **Groth16**（BN254 / alt_bn128 配对），纯 Python 自实现，非 Schnorr |
| 公开输入绑定 | session_id、CSR 公钥 X/Y、challenge_hash、site、difficulty、commitment 全部进入 IC(x) |
| 防重放 | challenge 一次性消费；换会话/换公钥/换挑战 → 配对等式失效 |
| 客户端算力 | Web Worker 长链大数哈希 + 254 位椭圆曲线点乘；难度 10 目标约 180s，RAM 峰值 ≤2GB |
| 无 Web3 | 身份 CSR 由浏览器本地生成（随机密钥对），无需钱包/链上交互 |
| 服务端 | 九段流水线、可信代理剥 XFF、双层纯净度、Level N+ 策略、HMAC 票据 |
| 接入 | JavaScript / JSON / PHP / HTML 及 Apache `.htaccess`（2.4+），全部内嵌可配置的 `api.base_url` |
| 控制台 | Web 单页 + 微信小程序；固定账户 `administrator` + config.yaml 密码登录（无需注册），控制台内可修改密码；防护设置、动作记录、素材 |
| 部署 | Linux / Windows Server / macOS Server / FreeBSD / UNIX / Oracle 系；前置代理 nginx 或 **Apache 2.4+** |
| 运行 | **无需 venv**，`python3 start.py` 直接运行 |

## 快速开始

```bash
# 1. 无需 venv，直接运行
python3 start.py

# 2. 先在 config.yaml 设置 auth.console_password 为强密码（默认 CHANGE_ME 会拒绝登录）
#    再打开控制台，用账户名 administrator + 该密码登录
http://127.0.0.1:8080/console/login

# 3. 修改接入地址后重启；校验配置
python3 scripts/check_waf_config.py .
```

### 控制台登录与改密

- **无需注册**：账户名固定 `administrator`，口令唯一来源是 `config.yaml` 的 `auth.console_password`。
- **强制设置密码**：保持默认值 `"CHANGE_ME"` 时登录接口返回 503 并在登录页给出醒目提示，必须自行改为强密码后重启服务。
- **修改密码**：登录后在「账户安全」页（小程序在「设置」页）输入当前密码、新密码（≥8 位）与确认密码；服务端原地写回 `config.yaml` 并保留行内注释，新密码立即生效、旧密码随即失效。
- **会话**：登录成功下发 `waf_sess` Cookie（12 小时）；小程序使用 `Authorization: Bearer` 会话令牌。登出立即吊销。
- SMTP/OTP 相关配置仍保留在 yaml 中以兼容其它模块，但控制台登录/注册已不再使用；注册入口已移除。

生产部署前：
1. 改 `config.yaml` 的 `api.base_url`（接入地址）、`auth.console_password`（登录密码）、`tls.*`；务必删除默认的 `CHANGE_ME` 占位密码。
2. 重新可信设置并销毁毒物：`python3 scripts/setup_groth16.py --rounds 8 --out keys/`，删除 `keys/TOXIC_WASTE_DO_NOT_SHIP.txt`。
3. 详见 `deploy/DEPLOY.md`。

## 目录结构

```
groth16-waf/
├── start.py                 启动入口（无 venv）
├── config.yaml              唯一配置源（接入地址、难度、等级、控制台账户/密码…）
├── waf/
│   ├── crypto/              零依赖密码学：fields / bn254 / groth16 / circuit
│   ├── server.py            HTTP 服务端（标准库）
│   ├── pipeline.py          九段流水线与策略合成
│   ├── challenge.py         挑战签发/Groth16 校验
│   ├── console.py           固定管理员认证、改密、设置、记录
│   ├── mailer.py            SMTP 投递
│   ├── integrations_gen.py  五种接入代码生成（含 Apache .htaccess）
│   └── web/                 Web 控制台页面
├── public/
│   ├── challenge.html       人机验证挑战页
│   └── js/                  浏览器端 prover（bn254.js / groth16_prover.js /
│                             bigint_json.js / challenge-worker.js）
├── integrations/            JS/JSON/PHP/HTML/htaccess 接入代码（含接入地址）
├── miniprogram/             微信小程序控制面板
├── keys/                    Groth16 proving/verifying key
├── deploy/                  六套系统部署模板 + nginx.conf + apache/waf.conf（2.4+）+ DEPLOY.md
├── scripts/                 setup_groth16.py / check_waf_config.py
└── tests/                   自检
```

## API 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/challenge/issue` | 签发挑战（下发域元素与参数） |
| POST | `/challenge/verify` | 校验 Groth16 证明，成功 Set-Cookie `waf_ticket` |
| GET | `/decision` | 供 SDK/网关：PASS / CHALLENGE / BLOCK |
| GET | `/console/auth/status` | 查询登录账户名与密码是否已配置 |
| POST | `/console/auth/login` | 用户名 + 密码登录（`username=administrator`，密码来自 config.yaml） |
| POST | `/console/auth/change-password` | 修改 administrator 密码（需登录，写回 config.yaml） |
| POST | `/console/auth/logout` | 登出并吊销会话 |
| GET/PUT | `/console/settings` | 防护设置（难度、两个等级、两个 allow 开关、接入地址） |
| GET | `/console/records[.csv]` | 动作记录与导出 |
| GET | `/console/overview` | 概览统计 |

## 自检

```bash
python3 tests/test_groth16.py        # Groth16 setup/prove/verify + 防篡改 + 序列化
python3 tests/test_e2e.py            # 端到端：签发→证明→验证→防重放（需启动服务）
python3 tests/test_console_auth.py   # 控制台用户名+密码登录、改密写回 yaml、会话吊销
python3 tests/test_apache_config.py  # Apache 2.4+ 配置兼容性
node tests/test_browser_prover.js    # 浏览器端 Groth16 prover
python3 scripts/check_waf_config.py .
```

## 安全边界

只做防御：不产出绕过、压测他人站点、批量注册、验证码代打等攻击能力。IP/代理信誉仅用离线库 + 自建观测。

> 随包 `keys/` 为一次性演示设置，仅供开箱自检。生产必须重新可信设置并销毁毒物。
