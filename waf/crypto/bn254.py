"""BN254 (alt_bn128) 椭圆曲线与 optimal ate 配对 —— 零依赖纯 Python。

Groth16 验证需要一个双线性配对 e: G1 × G2 → GT。本模块提供：
- G1：Fq 上 y² = x³ + 3 的点
- G2：Fq2 上扭曲曲线的点
- pairing(Q∈G2, P∈G1) → Fq12
- 点加/倍点/标量乘、twist、point-at-infinity(None) 约定

算法与常量取自 py_ecc（MIT），仅作公式参考，本文件为独立重写。
"""
from __future__ import annotations

from .fields import FQ, FQ2, FQ12, FIELD_MODULUS, CURVE_ORDER

b = FQ(3)
b2 = FQ2([3, 0]) / FQ2([9, 1])          # 扭曲曲线系数
b12 = FQ12([3] + [0] * 11)

# G1 生成元
G1 = (FQ(1), FQ(2))
# G2 生成元（标准 alt_bn128）
G2 = (
    FQ2([
        10857046999023057135944570762232829481370756359578518086990519993285655852781,
        11559732032986387107991004021392285783925812861821192530917403151452391805634,
    ]),
    FQ2([
        8495653923123431417604973247489272438418190587263600148770280649306958101930,
        4082367875863433681332203403145435568316851327593401208105741076214120093531,
    ]),
)

ATE_LOOP_COUNT = 29793968203157093288
LOG_ATE_LOOP_COUNT = 63


def is_inf(pt) -> bool:
    return pt is None


def is_on_curve(pt, curve_b) -> bool:
    if pt is None:
        return True
    x, y = pt
    return y * y == x * x * x + curve_b


def double(pt):
    if pt is None:
        return None
    x, y = pt
    if y == 0:
        return None
    m = (3 * x * x) / (2 * y)
    new_x = m * m - 2 * x
    new_y = m * (x - new_x) - y
    return (new_x, new_y)


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if y1 == y2:
            return double(p1)
        return None
    m = (y2 - y1) / (x2 - x1)
    new_x = m * m - x1 - x2
    new_y = m * (x1 - new_x) - y1
    return (new_x, new_y)


def negate(pt):
    if pt is None:
        return None
    return (pt[0], -pt[1])


def multiply(pt, n: int):
    if n == 0 or pt is None:
        return None
    if n < 0:
        return multiply(negate(pt), -n)
    result = None
    addend = pt
    e = n
    while e:
        if e & 1:
            result = add(result, addend)
        addend = double(addend)
        e >>= 1
    return result


# Fq12 中的 w（多项式变量），用于扭曲映射
W = FQ12([0, 1] + [0] * 10)


def twist(pt):
    """G2(Fq2) → G12(Fq12) 的扭曲映射（同构 + 除以 w²/w³）。"""
    if pt is None:
        return None
    _x, _y = pt
    # 同构 Z[p]/[u²+1] → Z[p]/[x²-18x+82]
    xcoeffs = [_x.coeffs[0] - _x.coeffs[1] * 9, _x.coeffs[1]]
    ycoeffs = [_y.coeffs[0] - _y.coeffs[1] * 9, _y.coeffs[1]]
    nx = FQ12([int(xcoeffs[0])] + [0] * 5 + [int(xcoeffs[1])] + [0] * 5)
    ny = FQ12([int(ycoeffs[0])] + [0] * 5 + [int(ycoeffs[1])] + [0] * 5)
    return (nx * W ** 2, ny * W ** 3)


def cast_point_to_fq12(pt):
    """G1(Fq) → G12(Fq12)。"""
    if pt is None:
        return None
    x, y = pt
    return (FQ12([int(x), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            FQ12([int(y), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))


def linefunc(P1, P2, T):
    """切线/弦线在 T 处的取值。"""
    x1, y1 = P1
    x2, y2 = P2
    xt, yt = T
    if x1 != x2:
        m = (y2 - y1) / (x2 - x1)
        return m * (xt - x1) - (yt - y1)
    elif y1 == y2:
        m = 3 * x1 * x1 / (2 * y1)
        return m * (xt - x1) - (yt - y1)
    return xt - x1


def miller_loop(Q, P) -> FQ12:
    if Q is None or P is None:
        return FQ12.one()
    R = Q
    f = FQ12.one()
    for i in range(LOG_ATE_LOOP_COUNT, -1, -1):
        f = f * f * linefunc(R, R, P)
        R = double(R)
        if ATE_LOOP_COUNT & (2 ** i):
            f = f * linefunc(R, Q, P)
            R = add(R, Q)
    Q1 = (Q[0] ** FIELD_MODULUS, Q[1] ** FIELD_MODULUS)
    nQ2 = (Q1[0] ** FIELD_MODULUS, -Q1[1] ** FIELD_MODULUS)
    f = f * linefunc(R, Q1, P)
    R = add(R, Q1)
    f = f * linefunc(R, nQ2, P)
    return f ** ((FIELD_MODULUS ** 12 - 1) // CURVE_ORDER)


def pairing(Q, P) -> FQ12:
    """双线性配对：Q∈G2, P∈G1 → GT(Fq12)。"""
    if not is_on_curve(Q, b2) or not is_on_curve(P, b):
        raise ValueError("点不在曲线上")
    return miller_loop(twist(Q), cast_point_to_fq12(P))


def gt_one() -> FQ12:
    return FQ12.one()


def gt_mul(a: FQ12, b: FQ12) -> FQ12:
    return a * b


def gt_pow(a: FQ12, n: int) -> FQ12:
    return a ** n
