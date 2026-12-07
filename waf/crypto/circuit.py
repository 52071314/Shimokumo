"""人机验证 R1CS 电路 —— 把会话标识与身份 CSR 公钥显式绑定为公开输入。

公开输入（下标 1..7，下标 0 恒为 1）：
    1 session_hash  2 csr_px  3 csr_py  4 challenge_hash
    5 site_hash     6 difficulty  7 commitment

私有见证：
    8         secret（客户端高算力求出的秘密）
    9..8+R    MiMC 链 v_1..v_R
    每轮两个辅助量 u_i, u2_i
    t1, t2

约束（每条 (A·z)(B·z) = (C·z)）：
    (secret + csr_px)(secret + csr_py) = t1
    (t1 + session)(challenge + site + difficulty) = t2
    每轮 i: (v_{i-1}+c_i)·1 = u ; u·u = u2 ; u2·u = v_i   （三次幂 MiMC，纯算力）
    (t2 + v_R)·1 = commitment

安全语义：session / csr_px / csr_py / challenge / site / difficulty / commitment
全部进入 Groth16 的 IC(x)。换会话、换身份公钥、换挑战都会破坏配对等式 →
从根本上防重放、防跨会话/跨身份复用；secret 只存在客户端 → 零知识。
客户端算力来自 R 轮三次幂链 + 每轮多次椭圆曲线点乘；难度 10 用高 R 达到目标耗时。
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import List, Sequence

from .fields import CURVE_ORDER as R
from .groth16 import Constraint, R1CS

ROUND_CONSTANTS = [(i * 0x9E3779B97F4A7C15 + 0x243F6A8885A308D3) % R for i in range(4096)]

PUBLIC_NAMES = ["session_hash", "csr_px", "csr_py", "challenge_hash", "site_hash", "difficulty", "commitment"]
N_PUBLIC = len(PUBLIC_NAMES)
SEC = 1 + N_PUBLIC          # secret = 8
V_START = SEC + 1           # v_1 = 9


def field_hash(data: bytes) -> int:
    return int.from_bytes(hashlib.sha256(data).digest(), "big") % R


def mimc_round(x: int, rnd: int) -> int:
    v = (x + ROUND_CONSTANTS[rnd % len(ROUND_CONSTANTS)]) % R
    return v * v % R * v % R


@dataclass
class Layout:
    rounds: int
    t1: int
    t2: int
    u_base: int     # u_i  = u_base + 2*i
    u2_base: int    # u2_i = u2_base + 2*i
    n_vars: int

    @property
    def y_idx(self):
        return V_START + self.rounds - 1

    def u(self, i): return self.u_base + 2 * i
    def u2(self, i): return self.u2_base + 2 * i


def layout_for(rounds: int) -> Layout:
    u_base = V_START + rounds
    u2_base = u_base + 1
    t1 = u_base + 2 * rounds
    t2 = t1 + 1
    n_vars = t2 + 1
    return Layout(rounds, t1, t2, u_base, u2_base, n_vars)


def build_circuit(rounds: int = 8) -> R1CS:
    L = layout_for(rounds)
    con: List[Constraint] = []
    # 身份/会话绑定
    con.append(Constraint(A={SEC: 1, 2: 1}, B={SEC: 1, 3: 1}, C={L.t1: 1}))
    con.append(Constraint(A={L.t1: 1, 1: 1}, B={4: 1, 5: 1, 6: 1}, C={L.t2: 1}))
    # MiMC 三次幂链
    for i in range(rounds):
        cur = SEC if i == 0 else V_START + i - 1
        v_i = V_START + i
        c = ROUND_CONSTANTS[i]
        con.append(Constraint(A={cur: 1, 0: c}, B={0: 1}, C={L.u(i): 1}))
        con.append(Constraint(A={L.u(i): 1}, B={L.u(i): 1}, C={L.u2(i): 1}))
        con.append(Constraint(A={L.u2(i): 1}, B={L.u(i): 1}, C={v_i: 1}))
    # 承诺绑定
    con.append(Constraint(A={L.t2: 1, L.y_idx: 1}, B={0: 1}, C={7: 1}))
    return R1CS(n_vars=L.n_vars, constraints=con, public_indices=list(range(1, 1 + N_PUBLIC)))


def compute_commitment(rounds: int, public_prefix: Sequence[int], secret: int) -> int:
    """根据公开输入（前 6 个）与 secret 计算 commitment（第 7 个公开输入）。"""
    L = layout_for(rounds)
    t1 = (secret + public_prefix[1]) % R * ((secret + public_prefix[2]) % R) % R
    t2 = (t1 + public_prefix[0]) % R * ((public_prefix[3] + public_prefix[4] + public_prefix[5]) % R) % R
    cur = secret % R
    for i in range(rounds):
        cur = mimc_round(cur, i)
    return (t2 + cur) % R


def witness_for(rounds: int, public_values: Sequence[int], secret: int) -> List[int]:
    L = layout_for(rounds)
    z = [0] * L.n_vars
    z[0] = 1
    for i, v in enumerate(public_values):
        z[1 + i] = int(v) % R
    s = int(secret) % R
    z[SEC] = s
    cur = s
    for i in range(rounds):
        u = (cur + ROUND_CONSTANTS[i]) % R
        z[L.u(i)] = u
        z[L.u2(i)] = u * u % R
        cur = z[L.u2(i)] * u % R
        z[V_START + i] = cur
    z[L.t1] = (z[SEC] + z[2]) * (z[SEC] + z[3]) % R
    z[L.t2] = (z[L.t1] + z[1]) * (z[4] + z[5] + z[6]) % R
    return z
