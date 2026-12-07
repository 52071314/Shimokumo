#!/usr/bin/env python3
"""Python 入口（等价别名）。真正的启动入口是项目根目录的 start.py。

    python3 src/python/main.py   # 等价于 python3 start.py

九段流水线已实现于 waf/pipeline.py 与 waf/server.py：
1 TLS  2 解析  3 站点密钥  4 可信代理剥 XFF  5 IP 评级
6 代理/VPN 判定  7 策略合成  8 Groth16 挑战/签票  9 审计
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from waf.server import main  # noqa: E402

if __name__ == "__main__":
    main()
