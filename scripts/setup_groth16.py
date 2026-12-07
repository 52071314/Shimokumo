#!/usr/bin/env python3
"""Groth16 可信设置（生产必做）。

用法：
    python3 scripts/setup_groth16.py --rounds 8 --out keys/

生成：
    groth16_vk.json   验证密钥（部署到服务端）
    groth16_pk.json   证明密钥（下发到浏览器/WebView 挑战页）
    TOXIC_WASTE_DO_NOT_SHIP.txt  毒物标量（仅本机留存；确认安全后可删除）

安全流程（多人仪式更佳）：
1. 在离线机器运行本脚本；τ/α/β/γ/δ 用 secrets 真随机生成。
2. 把 vk 部署到 WAF 服务端，pk 放到 public 静态目录供挑战页加载。
3. 删除 TOXIC_WASTE_DO_NOT_SHIP.txt 或移到离线冷存储。
4. 若任何人拿到毒物，可为任意公开输入伪造证明 —— 切勿随工程分发。

本工程随包附带的 vk/pk 是「一次性演示设置」，仅供开箱自检与联调。
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from waf.crypto import groth16 as g, circuit as c  # noqa: E402


def g1(pt):
    return None if pt is None else [int(pt[0]), int(pt[1])]


def g2(pt):
    if pt is None:
        return None
    return [[int(pt[0].coeffs[0]), int(pt[0].coeffs[1])],
            [int(pt[1].coeffs[0]), int(pt[1].coeffs[1])]]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=8,
                    help="MiMC 轮数；越大客户端算力越大、证明越慢")
    ap.add_argument("--out", default="keys")
    ap.add_argument("--toxic", default="",
                    help="可选：外部提供的毒物 5 个整数（逗号分隔），用于可复现 ceremony")
    args = ap.parse_args()
    if args.rounds < 1:
        print("[ERROR] rounds 必须 >= 1", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    r1cs = c.build_circuit(args.rounds)
    if args.toxic:
        toxic = [int(x) for x in args.toxic.split(",")]
        if len(toxic) != 5:
            print("[ERROR] --toxic 需要 5 个整数", file=sys.stderr)
            return 2
    else:
        toxic = [secrets.randbelow(g.R - 1) + 1 for _ in range(5)]

    print(f"[*] setup: rounds={args.rounds}, vars={r1cs.n_vars}, cons={r1cs.n_constraints}")
    pk, vk = g.setup(r1cs, toxic)

    vkobj = {
        "curve": "BN254/alt_bn128", "scheme": "Groth16",
        "circuit": {"rounds": args.rounds, "public_names": c.PUBLIC_NAMES,
                    "n_public": r1cs.n_public, "n_vars": r1cs.n_vars,
                    "n_constraints": r1cs.n_constraints},
        "verifying_key": vk.to_dict(),
        "note": "生产设置；毒物须安全销毁，禁止随工程分发",
    }
    (out / "groth16_vk.json").write_text(json.dumps(vkobj, indent=2, ensure_ascii=False))

    pkobj = {
        "curve": "BN254/alt_bn128", "scheme": "Groth16", "rounds": args.rounds,
        "public_names": c.PUBLIC_NAMES,
        "alpha_g1": g1(pk.alpha_g1), "alpha_g1_over_delta": g1(pk.alpha_g1_over_delta),
        "beta_g1_over_delta": g1(pk.beta_g1_over_delta), "beta_g2": g2(pk.beta_g2),
        "A_g1": [g1(x) for x in pk.A_g1], "B_g2": [g2(x) for x in pk.B_g2],
        "C_g1_over_delta": [g1(x) for x in pk.C_g1_over_delta],
        "H_g1_over_delta": [g1(x) for x in pk.H_g1_over_delta],
        "A_scalar": pk.A_scalar, "B_scalar": pk.B_scalar,
        "public_indices": pk.public_indices,
    }
    (out / "groth16_pk.json").write_text(json.dumps(pkobj, separators=(",", ":")))

    waste = out / "TOXIC_WASTE_DO_NOT_SHIP.txt"
    waste.write_text(
        "# Groth16 毒物标量 [tau,alpha,beta,gamma,delta]\n"
        "# 警告：持有者可为任意公开输入伪造证明。生产确认后立即删除本文件！\n"
        + json.dumps(toxic)
    )
    os.chmod(waste, 0o600)
    print(f"[✓] 已生成 {out}/groth16_vk.json, groth16_pk.json")
    print("[!] 请安全销毁 TOXIC_WASTE_DO_NOT_SHIP.txt 后再交付")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
