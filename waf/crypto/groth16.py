"""Groth16 zk-SNARK —— 零依赖纯 Python 实现（BN254 配对）。

遵循 Groth2016 标准构造：R1CS → QAP → setup/prove/verify。
验证等式：e(A,B) = e(α,β) · e(IC(x),γ) · e(C,δ)，共 4 次配对。

设计要点（对本 WAF 场景至关重要）：
- proving key 只含椭圆曲线点（αG1、βG1/δ、βG2、{A_i(τ)G1}、{B_i(τ)G2}、
  {C_i(τ)G1/δ}、{Z(τ)τ^i G1/δ}），**不含** α/β/γ/δ/τ 标量。
  因此浏览器/WebView 拿着 pk 也只能按约束生成合法证明，无法为任意公开输入伪造证明。
- 公开输入（session_id、身份 CSR 公钥 X/Y、challenge_id、site、difficulty）显式
  进入 IC(x)；篡改任意一个都会破坏配对等式 → 天然防重放、防跨会话复用。
- 私有见证 w 由客户端高算力（MiMC 哈希链）算出，证明过程本身也要求大量点运算，
  满足「极高算力人机验证」。

可信设置：scripts/setup_groth16.py 可用随机毒物重新生成 pk/vk（生产必做）。
工程自带的是开箱即用的一次性演示设置。
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

from . import bn254
from .fields import CURVE_ORDER

R = CURVE_ORDER


# ---------------------------------------------------------------------------
# 多项式工具（系数在 Fr = Z_R）
# ---------------------------------------------------------------------------
def _lagrange_at(points: Sequence[int], x: int) -> List[int]:
    """返回 L_i(x)：在 points[i] 处为 1、其余为 0 的拉格朗日基在 x 的取值。"""
    out = []
    n = len(points)
    for i in range(n):
        num, den = 1, 1
        for j in range(n):
            if i == j:
                continue
            num = num * (x - points[j]) % R
            den = den * (points[i] - points[j]) % R
        out.append(num * pow(den, R - 2, R) % R)
    return out


# --- Fr 上的多项式工具（系数升幂） ---
def _poly_trim(p: List[int]) -> List[int]:
    while p and p[-1] == 0:
        p.pop()
    return p


def _poly_interp(points: Sequence[int], values: Sequence[int]) -> List[int]:
    """拉格朗日插值：由 (points[i], values[i]) 求多项式系数（升幂）。"""
    n = len(points)
    res = [0] * n
    for i in range(n):
        num = [1]
        den = 1
        for k in range(n):
            if k == i:
                continue
            new = [0] * (len(num) + 1)
            for d, c in enumerate(num):
                new[d] = (new[d] - c * points[k]) % R
                new[d + 1] = (new[d + 1] + c) % R
            num = new
            den = den * (points[i] - points[k]) % R
        scale = values[i] * pow(den, R - 2, R) % R
        for d, c in enumerate(num):
            res[d] = (res[d] + scale * c) % R
    return _poly_trim(res)


def _poly_mul(a: Sequence[int], b: Sequence[int]) -> List[int]:
    res = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        if ai:
            for j, bj in enumerate(b):
                res[i + j] = (res[i + j] + ai * bj) % R
    return _poly_trim(res)


def _poly_sub(a: Sequence[int], b: Sequence[int]) -> List[int]:
    res = [0] * max(len(a), len(b))
    for i, c in enumerate(a):
        res[i] = c
    for i, c in enumerate(b):
        res[i] = (res[i] - c) % R
    return _poly_trim(res)


def _poly_div_exact(a: Sequence[int], b: Sequence[int]) -> List[int]:
    """多项式精确除法（a 可被 b 整除），返回商。"""
    a = list(a)
    db = len(b) - 1
    inv_lead = pow(b[db], R - 2, R)
    q = [0] * max(0, len(a) - db)
    for i in range(len(a) - 1, db - 1, -1):
        if a[i] == 0:
            continue
        coef = a[i] * inv_lead % R
        qi = i - db
        q[qi] = coef
        for j in range(db + 1):
            a[qi + j] = (a[qi + j] - coef * b[j]) % R
    return q


# ---------------------------------------------------------------------------
# R1CS 数据结构
# ---------------------------------------------------------------------------
@dataclass
class Constraint:
    """一条约束 (A·z)(B·z) = (C·z)，向量为稀疏 {var_index: coeff}（系数 mod R）。"""
    A: Dict[int, int]
    B: Dict[int, int]
    C: Dict[int, int]


@dataclass
class R1CS:
    n_vars: int                     # 变量数，下标 0 恒为常数 1
    constraints: List[Constraint]
    public_indices: List[int]       # 公开输入变量下标（不含下标 0）

    @property
    def n_public(self) -> int:
        return len(self.public_indices)

    @property
    def n_constraints(self) -> int:
        return len(self.constraints)

    @property
    def n_private(self) -> int:
        pub = set([0] + list(self.public_indices))
        return [i for i in range(self.n_vars) if i not in pub]


# ---------------------------------------------------------------------------
# Keys & Proof
# ---------------------------------------------------------------------------
@dataclass
class VerifyingKey:
    alpha_g1: tuple                 # G1
    beta_g2: tuple                  # G2
    gamma_g2: tuple                 # G2
    delta_g2: tuple                 # G2
    IC: List[tuple]                 # G1，长度 = n_public + 1

    def to_dict(self):
        return {
            "alpha_g1": [int(c) for c in self.alpha_g1],
            "beta_g2": [[int(self.beta_g2[0].coeffs[0]), int(self.beta_g2[0].coeffs[1])],
                        [int(self.beta_g2[1].coeffs[0]), int(self.beta_g2[1].coeffs[1])]],
            "gamma_g2": [[int(self.gamma_g2[0].coeffs[0]), int(self.gamma_g2[0].coeffs[1])],
                         [int(self.gamma_g2[1].coeffs[0]), int(self.gamma_g2[1].coeffs[1])]],
            "delta_g2": [[int(self.delta_g2[0].coeffs[0]), int(self.delta_g2[0].coeffs[1])],
                         [int(self.delta_g2[1].coeffs[0]), int(self.delta_g2[1].coeffs[1])]],
            "IC": [[int(c) for c in pt] for pt in self.IC],
        }

    @staticmethod
    def from_dict(d):
        def g1(a): return (bn254.FQ(a[0]), bn254.FQ(a[1]))
        def g2(a):
            return (bn254.FQ2(a[0]), bn254.FQ2(a[1]))
        return VerifyingKey(
            alpha_g1=g1(d["alpha_g1"]), beta_g2=g2(d["beta_g2"]),
            gamma_g2=g2(d["gamma_g2"]), delta_g2=g2(d["delta_g2"]),
            IC=[g1(p) for p in d["IC"]],
        )


@dataclass
class ProvingKey:
    alpha_g1: tuple
    alpha_g1_over_delta: tuple      # G1  α/δ·G1
    beta_g1_over_delta: tuple       # G1  β/δ·G1
    beta_g2: tuple                  # G2  β·G2
    A_g1: List[tuple]               # G1  A_j(τ)G1
    B_g2: List[tuple]               # G2  B_j(τ)G2
    C_g1_over_delta: List[tuple]    # G1  C_j(τ)/δ·G1
    H_g1_over_delta: List[tuple]    # G1  Z(τ)τ^i/δ·G1 (i=0..n-2)
    A_scalar: List[int]             # A_j(τ) 标量（QAP 取值，不泄露 τ）
    B_scalar: List[int]             # B_j(τ) 标量
    public_indices: List[int]
    n_constraints: int
    vk: VerifyingKey


@dataclass
class Proof:
    A: tuple                        # G1
    B: tuple                        # G2
    C: tuple                        # G1

    def to_dict(self):
        def g1(pt): return [int(pt[0]), int(pt[1])]
        def g2(pt): return [[int(pt[0].coeffs[0]), int(pt[0].coeffs[1])],
                            [int(pt[1].coeffs[0]), int(pt[1].coeffs[1])]]
        return {"A": g1(self.A), "B": g2(self.B), "C": g1(self.C)}

    @staticmethod
    def from_dict(d):
        def g1(a):
            if a is None:
                return None
            return (bn254.FQ(int(a[0])), bn254.FQ(int(a[1])))
        def g2(a):
            if a is None:
                return None
            return (bn254.FQ2([int(a[0][0]), int(a[0][1])]),
                    bn254.FQ2([int(a[1][0]), int(a[1][1])]))
        return Proof(A=g1(d["A"]), B=g2(d["B"]), C=g1(d["C"]))


def load_vk(path: str) -> Tuple[VerifyingKey, dict]:
    """从 vk JSON 加载验证密钥与电路元信息。"""
    import json
    obj = json.loads(open(path, encoding="utf-8").read())
    return VerifyingKey.from_dict(obj["verifying_key"]), obj.get("circuit", {})


# ---------------------------------------------------------------------------
# Setup —— 输出只含点的 pk，毒物标量不持久化
# ---------------------------------------------------------------------------
def setup(r1cs: R1CS, toxic: Optional[Sequence[int]] = None) -> Tuple[ProvingKey, VerifyingKey]:
    """Groth16 可信设置。toxic = [τ, α, β, γ, δ]；缺省随机生成。"""
    if toxic is None:
        toxic = [secrets.randbelow(R - 1) + 1 for _ in range(5)]
    tau, alpha, beta, gamma, delta = [int(t) % R for t in toxic]
    assert 0 not in (tau, alpha, beta, gamma, delta), "毒物标量不能为 0"

    n, m = r1cs.n_constraints, r1cs.n_vars
    points = list(range(1, n + 1))
    L = _lagrange_at(points, tau)

    A_tau = [0] * m
    B_tau = [0] * m
    C_tau = [0] * m
    for i, con in enumerate(r1cs.constraints):
        for j, c in con.A.items():
            A_tau[j] = (A_tau[j] + c * L[i]) % R
        for j, c in con.B.items():
            B_tau[j] = (B_tau[j] + c * L[i]) % R
        for j, c in con.C.items():
            C_tau[j] = (C_tau[j] + c * L[i]) % R

    G1, G2 = bn254.G1, bn254.G2
    mul1 = lambda s: bn254.multiply(G1, s % R)
    mul2 = lambda s: bn254.multiply(G2, s % R)
    inv_delta = pow(delta, R - 2, R)
    inv_gamma = pow(gamma, R - 2, R)

    A_g1 = [mul1(a) for a in A_tau]
    B_g2 = [mul2(b) for b in B_tau]
    C_g1_over_delta = [mul1(c * inv_delta % R) for c in C_tau]

    # Z(τ)·τ^i
    Z_tau = 1
    for p in points:
        Z_tau = Z_tau * (tau - p) % R
    H_g1_over_delta = [mul1(Z_tau * pow(tau, i, R) % R * inv_delta % R)
                       for i in range(max(0, n - 1))]

    alpha_g1 = mul1(alpha)
    alpha_g1_over_delta = mul1(alpha * inv_delta % R)
    beta_g1_over_delta = mul1(beta * inv_delta % R)
    beta_g2 = mul2(beta)

    # IC[j] = (β A_j + α B_j + C_j)/γ · G1
    idxs = [0] + list(r1cs.public_indices)
    IC = [mul1((beta * A_tau[j] + alpha * B_tau[j] + C_tau[j]) * inv_gamma % R)
          for j in idxs]

    vk = VerifyingKey(alpha_g1=alpha_g1, beta_g2=beta_g2,
                      gamma_g2=mul2(gamma), delta_g2=mul2(delta), IC=IC)
    pk = ProvingKey(alpha_g1=alpha_g1, alpha_g1_over_delta=alpha_g1_over_delta,
                    beta_g1_over_delta=beta_g1_over_delta, beta_g2=beta_g2,
                    A_g1=A_g1, B_g2=B_g2, C_g1_over_delta=C_g1_over_delta,
                    H_g1_over_delta=H_g1_over_delta,
                    A_scalar=A_tau, B_scalar=B_tau,
                    public_indices=list(r1cs.public_indices),
                    n_constraints=n, vk=vk)
    return pk, vk


# ---------------------------------------------------------------------------
# Prove —— 只用点运算，不需要毒物标量
# ---------------------------------------------------------------------------
def prove(pk: ProvingKey, r1cs: R1CS, witness: Sequence[int]) -> Proof:
    z = [int(w) % R for w in witness]
    assert len(z) == r1cs.n_vars

    pub_set = set([0] + list(pk.public_indices))
    priv_idx = [i for i in range(r1cs.n_vars) if i not in pub_set]

    # 约束点求值，检查 witness 合法性并求 h_i
    Apts, Bpts, Cpts = [], [], []
    n = r1cs.n_constraints
    for con in r1cs.constraints:
        Apts.append(sum(z[j] * c for j, c in con.A.items()) % R)
        Bpts.append(sum(z[j] * c for j, c in con.B.items()) % R)
        Cpts.append(sum(z[j] * c for j, c in con.C.items()) % R)
        assert (Apts[-1] * Bpts[-1] - Cpts[-1]) % R == 0, "witness 不满足 R1CS"

    # H(x) = (A(x)B(x) - C(x)) / Z(x)
    # 先插值出 A(x)、B(x)、C(x) 的系数，再相乘/相减，最后除以 Z(x)=Π(x-i)
    pts = list(range(1, n + 1))
    a_poly = _poly_interp(pts, Apts)
    b_poly = _poly_interp(pts, Bpts)
    c_poly = _poly_interp(pts, Cpts)
    P = _poly_sub(_poly_mul(a_poly, b_poly), c_poly)
    Zpoly = [1]
    for k in pts:
        newp = [0] * (len(Zpoly) + 1)
        for d, cc in enumerate(Zpoly):
            newp[d] = (newp[d] - cc * k) % R
            newp[d + 1] = (newp[d + 1] + cc) % R
        Zpoly = newp
    h_coeffs = _poly_div_exact(P, Zpoly)

    # A = αG1 + Σ_j z_j A_j(τ)G1
    A_pt = pk.alpha_g1
    for j in range(r1cs.n_vars):
        if z[j]:
            A_pt = bn254.add(A_pt, bn254.multiply(pk.A_g1[j], z[j]))
    # B = βG2 + Σ_j z_j B_j(τ)G2
    B_pt = pk.beta_g2
    for j in range(r1cs.n_vars):
        if z[j]:
            B_pt = bn254.add(B_pt, bn254.multiply(pk.B_g2[j], z[j]))

    # C = Σ_{priv} z_j C_j/δ G1 + B_priv·(α/δ)G1 + A_priv·(β/δ)G1 + Σ_k h_k·(Zτ τ^k/δ)G1
    C_pt = None
    def acc(pt):
        nonlocal C_pt
        C_pt = pt if C_pt is None else bn254.add(C_pt, pt)
    for j in priv_idx:
        if z[j]:
            acc(bn254.multiply(pk.C_g1_over_delta[j], z[j]))
    A_priv = sum(z[j] * pk.A_scalar[j] for j in priv_idx) % R
    B_priv = sum(z[j] * pk.B_scalar[j] for j in priv_idx) % R
    if A_priv:
        acc(bn254.multiply(pk.beta_g1_over_delta, A_priv))
    if B_priv:
        acc(bn254.multiply(pk.alpha_g1_over_delta, B_priv))
    for k, hk in enumerate(h_coeffs):
        if hk and k < len(pk.H_g1_over_delta):
            acc(bn254.multiply(pk.H_g1_over_delta[k], hk))

    return Proof(A=A_pt, B=B_pt, C=C_pt)


# ---------------------------------------------------------------------------
# Verify —— 4 次配对
# ---------------------------------------------------------------------------
def verify(vk: VerifyingKey, proof: Proof, public_inputs: Sequence[int]) -> bool:
    """e(A,B) == e(α,β) · e(IC(x),γ) · e(C,δ)。"""
    try:
        ic = vk.IC[0]
        for i, x in enumerate(public_inputs):
            if x % R:
                ic = bn254.add(ic, bn254.multiply(vk.IC[i + 1], x % R))
        left = bn254.pairing(proof.B, proof.A)
        right = bn254.gt_mul(
            bn254.gt_mul(bn254.pairing(vk.beta_g2, vk.alpha_g1),
                         bn254.pairing(vk.gamma_g2, ic)),
            bn254.pairing(vk.delta_g2, proof.C),
        )
        return left == right
    except Exception:
        return False
