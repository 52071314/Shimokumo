#!/usr/bin/env python3
"""端到端自检：签发 → 用内存 prover 生成证明 → HTTP 提交 → 验证 → 防重放。

用法：先 `python3 start.py`，再 `python3 tests/test_e2e.py`。
（浏览器 JS prover 的等价流程已通过 tests/test_browser_prover.js 交叉验证）
"""
from __future__ import annotations

import json
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from waf.crypto import groth16 as g, circuit as c  # noqa: E402

BASE = "http://127.0.0.1:8080"


def get(path):
    return json.load(urllib.request.urlopen(BASE + path, timeout=10))


def post(path, body):
    req = urllib.request.Request(BASE + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        r = urllib.request.urlopen(req, timeout=120)
        return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.load(e)


def main():
    print("[*] 端到端自检")
    ch = get("/challenge/issue?site=shop.example.com&sid=e2e&csr=111:222")
    zk = ch["zkp"]
    rounds = zk["rounds"]
    r1cs = c.build_circuit(rounds)
    tox = json.loads((ROOT / "keys" / "TOXIC_WASTE_DO_NOT_SHIP.txt").read_text().splitlines()[-1])
    pk, _ = g.setup(r1cs, tox)

    secret = secrets.randbelow(g.R - 1) + 1
    pub = [int(zk["session_hash"]), int(zk["csr_px"]), int(zk["csr_py"]),
           int(zk["challenge_hash"]), int(zk["site_hash"]), int(ch["difficulty"])]
    commit = c.compute_commitment(rounds, pub, secret)
    full = pub + [commit]
    proof = g.prove(pk, r1cs, c.witness_for(rounds, full, secret))

    body = {"challenge_id": ch["challenge_id"], "site": "shop.example.com",
            "zkp": {"proof": proof.to_dict(), "commitment": commit}}
    status, resp = post("/challenge/verify", body)
    assert status == 200 and resp.get("ok"), f"验证应通过: {status} {resp}"
    print("    [✓] 合法证明通过")

    status, resp = post("/challenge/verify", body)
    assert status == 409, f"重放应被拒绝: {status} {resp}"
    print("    [✓] 重放攻击被拒绝 (409)")
    print("[✓] 全部通过")


if __name__ == "__main__":
    main()
