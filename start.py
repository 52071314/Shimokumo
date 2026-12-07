#!/usr/bin/env python3
"""Groth16 WAF 启动入口 —— 无需 venv，直接运行：python3 start.py

强制校验：仅使用 Python 标准库；如果系统恰好装了 PyYAML 会用之加速配置解析，
但没有也完全不影响运行（内置 YAML 子集解析器）。
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from waf.server import main  # noqa: E402

if __name__ == "__main__":
    main()
