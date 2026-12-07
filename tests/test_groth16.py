#!/usr/bin/env python3
"""Groth16 密码学自检：setup/prove/verify、公开输入篡改拒绝、序列化往返。"""
from __future__ import annotations

import json
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from waf.crypto import groth16 as g, circuit as c  # noqa: E402


def main():
    print("[*] Groth16 自检（BN254，纯 Python）")
    rounds = 4
    r1cs = c.build_circuit(rounds)
    print(f"    电路: {r1cs.n_vars} 变量, {r1cs.n_constraints} 约束, {r1cs.n_public} 公开输入")
    toxic = [secrets.randbelow(g.R - 1) + 1 for _ in range(5)]
    pk, vk = g.setup(r1cs, toxic)

    secret = secrets.randbelow(g.R - 1) + 1
    sess = c.field_hash(b"session-abc")
    px, py = c.field_hash(b"csr-x"), c.field_hash(b"csr-y")
    chal = c.field_hash(b"challenge-1")
    site = c.field_hash(b"shop.example.com")
    prefix = [sess, px, py, chal, site, 10]
    commit = c.compute_commitment(rounds, prefix, secret)
    pub = prefix + [commit]

    proof = g.prove(pk, r1cs, c.witness_for(rounds, pub, secret))
    assert g.verify(vk, proof, pub), "合法证明应通过"
    print("    [✓] 合法证明通过验证")

    # 篡改各类公开输入都必须失败
    for idx, name in enumerate(["会话标识", "CSR公钥X", "CSR公钥Y", "挑战", "站点", "难度", "承诺"]):
        bad = pub.copy()
        bad[idx] = (bad[idx] + 1) % g.R
        assert not g.verify(vk, proof, bad), f"篡改{name}应失败"
    print("    [✓] 篡改任一公开输入（会话/CSR公钥/挑战/…）均被拒绝")

    # 序列化往返
    pd = proof.to_dict()
    proof2 = g.Proof.from_dict(pd)
    assert g.verify(vk, proof2, pub), "序列化往返后应通过"
    print("    [✓] 证明序列化往返正确")

    # 从磁盘加载 vk（与随包 pk 同源）
    vk_file = ROOT / "keys" / "groth16_vk.json"
    toxic_file = ROOT / "keys" / "TOXIC_WASTE_DO_NOT_SHIP.txt"
    if vk_file.exists() and toxic_file.exists():
        loaded_vk, meta = g.load_vk(str(vk_file))
        disk_rounds = meta["rounds"]
        tox = json.loads(toxic_file.read_text().splitlines()[-1])
        disk_pk, _ = g.setup(c.build_circuit(disk_rounds), tox)
        pfx = prefix[:6]
        dcommit = c.compute_commitment(disk_rounds, pfx, secret)
        dpub = pfx + [dcommit]
        dproof = g.prove(disk_pk, c.build_circuit(disk_rounds),
                         c.witness_for(disk_rounds, dpub, secret))
        assert g.verify(loaded_vk, dproof, dpub), "磁盘 vk 验证应通过"
        print("    [✓] 随包 vk/pk 从磁盘加载并验证成功")
    print("[✓] 全部通过")


if __name__ == "__main__":
    main()
