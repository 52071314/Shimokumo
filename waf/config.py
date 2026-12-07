"""配置加载 —— 优先 PyYAML，缺失时用内置 YAML 子集解析器（保证无 venv 可运行）。

config.yaml 是本工程唯一的接入地址与运行参数来源；所有接入代码（JS/JSON/PHP/HTML）
都由 api.base_url 派生，禁止硬编码域名。
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict


def _parse_scalar(s: str) -> Any:
    s = s.strip()
    if not s:
        return ""
    if s[0] in "\"'" and s[-1] == s[0]:
        return s[1:-1]
    low = s.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        pass
    return s


def _mini_yaml(text: str) -> Dict[str, Any]:
    """解析工程 config.yaml 用到的 YAML 子集（映射、列表、标量、行内注释）。"""
    root: Dict[str, Any] = {}
    stack = [(-1, root)]
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        content = line.strip()
        # 去行内注释（值中 # 前需有空格）
        parts = content.split(" #", 1)
        content = parts[0].rstrip()
        while stack and indent <= stack[-1][0]:
            stack.pop()
        parent = stack[-1][1]
        if content.startswith("- "):
            item = _parse_scalar(content[2:])
            if isinstance(parent, list):
                parent.append(item)
            continue
        if ":" in content:
            key, _, val = content.partition(":")
            key = key.strip()
            val = val.strip()
            if val == "":
                # 判断下一行是否为列表项
                child: Any = {}
                parent[key] = child
                stack.append((indent, child))
            elif val.startswith("["):
                arr = [_parse_scalar(x) for x in val.strip("[]").split(",") if x.strip()]
                parent[key] = arr
            else:
                parent[key] = _parse_scalar(val)
    # 修正：把应视为列表的 {} 转成 list
    def fix(node):
        if isinstance(node, dict):
            for k, v in list(node.items()):
                if isinstance(v, dict) and v == {}:
                    node[k] = []
                else:
                    fix(v)
        elif isinstance(node, list):
            for v in node:
                fix(v)
    fix(root)
    return root


def load_config(path: str | Path) -> Dict[str, Any]:
    text = Path(path).read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore
        return yaml.safe_load(text)
    except ImportError:
        return _mini_yaml(text)


def get(cfg: Dict[str, Any], dotted: str, default=None):
    cur: Any = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def project_root() -> Path:
    return Path(__file__).resolve().parents[1]
