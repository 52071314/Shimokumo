"""有限域运算 —— BN254 (alt_bn128) 配对 friendly 曲线的数学基础。

零第三方依赖，纯 Python 标准库实现。参考 py_ecc 的域构造方式：
- Fq      : 素数域 GF(p)
- Fq2     : Fq[u]/(u^2 + 1)，模系数 (1, 0)
- Fq12    : Fq[w]/(w^12 - 18 w^6 + 82)，模系数 (82,0,0,0,0,0,-18,0,...,0)

本模块只提供域元素运算；曲线与配对在 bn254.py，Groth16 在 groth16.py。
"""
from __future__ import annotations

# BN254 / alt_bn128 参数
FIELD_MODULUS = 21888242871839275222246405745257275088696311157297823662689037894645226208583
CURVE_ORDER = 21888242871839275222246405745257275088548364400416034343698204186575808495617

FQ2_MODULUS_COEFFS = (1, 0)
FQ12_MODULUS_COEFFS = (82, 0, 0, 0, 0, 0, -18, 0, 0, 0, 0, 0)


def prime_field_inv(a: int, modulus: int) -> int:
    """费马小定理求逆（modulus 为素数）。"""
    return pow(a, modulus - 2, modulus)


def deg(p) -> int:
    """多项式次数（最高非零项的指数；零多项式返回末位下标）。"""
    d = len(p) - 1
    while p[d] == 0 and d:
        d -= 1
    return d


def poly_rounded_div(a, b):
    """多项式长除（系数在素数域），返回商的系数元组。"""
    dega = deg(a)
    degb = deg(b)
    temp = [x for x in a]
    o = [0 for _ in a]
    for i in range(dega - degb, -1, -1):
        o[i] += int(temp[degb + i] / b[degb])
        for c in range(degb + 1):
            temp[c + i] -= o[c]
    return tuple(o[:deg(o) + 1])


class FQ:
    """素数域 GF(p) 元素。"""
    __slots__ = ("n",)
    field_modulus = FIELD_MODULUS

    def __init__(self, val):
        if isinstance(val, FQ):
            self.n = val.n % self.field_modulus
        elif isinstance(val, int):
            self.n = val % self.field_modulus
        else:
            raise TypeError("FQ 需要 int 或 FQ")

    def _to_n(self, other):
        if isinstance(other, FQ):
            return other.n
        if isinstance(other, int):
            return other
        raise TypeError("操作数须为 int 或 FQ")

    def __add__(self, other):
        return FQ((self.n + self._to_n(other)) % self.field_modulus)

    def __radd__(self, other):
        return self + other

    def __sub__(self, other):
        return FQ((self.n - self._to_n(other)) % self.field_modulus)

    def __rsub__(self, other):
        return FQ((self._to_n(other) - self.n) % self.field_modulus)

    def __mul__(self, other):
        return FQ((self.n * self._to_n(other)) % self.field_modulus)

    def __rmul__(self, other):
        return self * other

    def __truediv__(self, other):
        on = self._to_n(other)
        return FQ(self.n * prime_field_inv(on, self.field_modulus) % self.field_modulus)

    def __rtruediv__(self, other):
        return FQ(prime_field_inv(self.n, self.field_modulus) * self._to_n(other) % self.field_modulus)

    def __pow__(self, exp: int):
        if exp == 0:
            return FQ(1)
        result = FQ(1)
        base = self
        e = exp
        while e > 0:
            if e & 1:
                result = result * base
            base = base * base
            e >>= 1
        return result

    def __neg__(self):
        return FQ(-self.n)

    def __eq__(self, other):
        try:
            return self.n == self._to_n(other)
        except TypeError:
            return False

    def __hash__(self):
        return hash(self.n)

    def __int__(self):
        return self.n

    def __repr__(self):
        return f"FQ({self.n})"

    @classmethod
    def one(cls):
        return cls(1)

    @classmethod
    def zero(cls):
        return cls(0)

    def inv(self):
        return FQ(prime_field_inv(self.n, self.field_modulus))


class FQP:
    """扩域通用运算：系数列表 + 模多项式归约。"""
    degree = 0
    field_modulus = FIELD_MODULUS

    def __init__(self, coeffs, modulus_coeffs):
        self.coeffs = tuple(FQ(c) for c in coeffs)
        self.modulus_coeffs = tuple(modulus_coeffs)

    def __add__(self, other):
        return type(self)([x + y for x, y in zip(self.coeffs, other.coeffs)])

    def __sub__(self, other):
        return type(self)([x - y for x, y in zip(self.coeffs, other.coeffs)])

    def __neg__(self):
        return type(self)([-c for c in self.coeffs])

    def __mul__(self, other):
        if isinstance(other, (int, FQ)):
            return type(self)([c * other for c in self.coeffs])
        b = [FQ(0) for _ in range(self.degree * 2 - 1)]
        for i in range(self.degree):
            for j in range(self.degree):
                b[i + j] = b[i + j] + self.coeffs[i] * other.coeffs[j]
        while len(b) > self.degree:
            exp = len(b) - self.degree - 1
            top = b.pop()
            for i in range(self.degree):
                b[exp + i] = b[exp + i] - top * FQ(self.modulus_coeffs[i])
        return type(self)(b)

    def __rmul__(self, other):
        return self * other

    def __truediv__(self, other):
        if isinstance(other, (int, FQ)):
            return type(self)([c / other for c in self.coeffs])
        return self * other.inv()

    def __pow__(self, exp: int):
        if exp == 0:
            return type(self)([1] + [0] * (self.degree - 1))
        result = type(self)([1] + [0] * (self.degree - 1))
        base = self
        e = exp
        while e > 0:
            if e & 1:
                result = result * base
            base = base * base
            e >>= 1
        return result

    def inv(self):
        lm = [FQ(1)] + [FQ(0)] * self.degree
        hm = [FQ(0)] * (self.degree + 1)
        low = list(self.coeffs) + [FQ(0)]
        high = list(self.modulus_coeffs) + [FQ(1)]
        while deg(low) > 0:
            r = list(poly_rounded_div(high, low))
            r += [FQ(0)] * (self.degree + 1 - len(r))
            nm = list(hm)
            new = list(high)
            for i in range(self.degree + 1):
                for j in range(self.degree + 1 - i):
                    nm[i + j] = nm[i + j] - lm[i] * r[j]
                    new[i + j] = new[i + j] - low[i] * r[j]
            lm, low, hm, high = nm, new, lm, low
        return type(self)(lm[:self.degree]) / low[0]

    def __eq__(self, other):
        if not isinstance(other, type(self)):
            return False
        return all(a == b for a, b in zip(self.coeffs, other.coeffs))

    def __repr__(self):
        return f"{type(self).__name__}({[int(c) for c in self.coeffs]})"

    @classmethod
    def one(cls):
        return cls([1] + [0] * (cls.degree - 1))

    @classmethod
    def zero(cls):
        return cls([0] * cls.degree)


class FQ2(FQP):
    degree = 2

    def __init__(self, coeffs):
        super().__init__(coeffs, FQ2_MODULUS_COEFFS)


class FQ12(FQP):
    degree = 12

    def __init__(self, coeffs):
        super().__init__(coeffs, FQ12_MODULUS_COEFFS)
