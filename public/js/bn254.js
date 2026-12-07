/*
 * bn254.js —— 浏览器端 BN254 域/曲线运算（纯 BigInt，无依赖，无 Web3 钱包）
 * 供 Groth16 prover 使用。所有公式与服务端 waf/crypto/fields.py、bn254.py 一致。
 */
(function (root) {
  'use strict';
  const P = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const bi = a => typeof a === 'bigint' ? a : BigInt(a);
  const mod = (a, m) => { a = bi(a); m = bi(m); a %= m; return a < 0n ? a + m : a; };
  const fp = a => mod(a, P);
  const fr = a => mod(a, R);
  // 费马小定理求逆（m 为素数），改用模幂，避免扩展欧几里得的边界错误
  const inv = (a, m) => { a = mod(a, m); if (a === 0n) return 0n;
    let e = m - 2n, result = 1n, base = a;
    while (e > 0n) { if (e & 1n) result = mod(result * base, m); base = mod(base * base, m); e >>= 1n; }
    return result; };

  // ---- Fq2 : a + b*u, u^2 = -1 ----
  const f2 = (a, b = 0n) => [fp(a), fp(b)];
  const _f2coerce = p => [bi(p[0]), bi(p[1])];
  const f2add = (x, y) => [fp(x[0] + y[0]), fp(x[1] + y[1])];
  const f2sub = (x, y) => [fp(x[0] - y[0]), fp(x[1] - y[1])];
  const f2neg = x => [fp(-x[0]), fp(-x[1])];
  const f2mul = (x, y) => [fp(x[0] * y[0] - x[1] * y[1]), fp(x[0] * y[1] + x[1] * y[0])];
  const f2inv = x => { const d = fp(x[0] * x[0] + x[1] * x[1]); const di = inv(d, P);
    return [fp(x[0] * di), fp(-x[1] * di)]; };
  const f2div = (x, y) => f2mul(x, f2inv(y));
  const f2pow = (x, e) => { let r = f2(1), b = x; while (e > 0n) { if (e & 1n) r = f2mul(r, b); b = f2mul(b, b); e >>= 1n; } return r; };
  const f2eq = (x, y) => x[0] === y[0] && x[1] === y[1];

  // ---- G1: y^2 = x^3 + 3 over Fq ----
  const G1 = [1n, 2n];
  const B1 = 3n;
  function g1add(p1, p2) {
    if (p1 === null) return p2; if (p2 === null) return p1;
    if (p1[0] === p2[0]) { if (fp(p1[1] + p2[1]) === 0n) return null; return g1double(p1); }
    const m = fp((p2[1] - p1[1]) * inv(p2[0] - p1[0], P));
    const x = fp(m * m - p1[0] - p2[0]);
    return [x, fp(m * (p1[0] - x) - p1[1])];
  }
  function g1double(p) {
    if (p === null) return null; if (p[1] === 0n) return null;
    const m = fp(3n * p[0] * p[0] * inv(2n * p[1], P));
    const x = fp(m * m - 2n * p[0]);
    return [x, fp(m * (p[0] - x) - p[1])];
  }
  function g1mul(pt, k) {
    if (pt === null || k === 0n) return null;
    let r = null, a = pt, e = fr(k);
    if (e === 0n) return null;
    while (e > 0n) { if (e & 1n) r = g1add(r, a); a = g1double(a); e >>= 1n; }
    return r;
  }

  // ---- G2: twist curve y^2 = x^3 + b2 over Fq2 ----
  const B2 = f2div(f2(3), f2(9, 1));
  const G2 = [
    f2(10857046999023057135944570762232829481370756359578518086990519993285655852781n,
        11559732032986387107991004021392285783925812861821192530917403151452391805634n),
    f2(8495653923123431417604973247489272438418190587263600148770280649306958101930n,
        4082367875863433681332203403145435568316851327593401208105741076214120093531n)
  ];
  function g2add(p1, p2) {
    if (p1 === null) return p2; if (p2 === null) return p1;
    if (f2eq(p1[0], p2[0])) { if (f2eq(p1[1], p2[1])) return g2double(p1); return null; }
    const m = f2div(f2sub(p2[1], p1[1]), f2sub(p2[0], p1[0]));
    const x = f2sub(f2sub(f2mul(m, m), p1[0]), p2[0]);
    return [x, f2sub(f2mul(m, f2sub(p1[0], x)), p1[1])];
  }
  function g2double(p) {
    if (p === null) return null; if (f2eq(p[1], f2(0))) return null;
    const num = f2mul(f2(3n), f2mul(p[0], p[0]));
    const den = f2mul(f2(2n), p[1]);
    const m = f2div(num, den);
    const x = f2sub(f2mul(m, m), f2mul(f2(2n), p[0]));
    return [x, f2sub(f2mul(m, f2sub(p[0], x)), p[1])];
  }
  function g2mul(pt, k) {
    if (pt === null || k === 0n) return null;
    let r = null, a = pt, e = fr(k);
    if (e === 0n) return null;
    while (e > 0n) { if (e & 1n) r = g2add(r, a); a = g2double(a); e >>= 1n; }
    return r;
  }

  // 反序列化：G1 点 [x,y] 或 null；G2 点 [[a0,a1],[b0,b1]] 或 null
  const deG1 = a => a === null ? null : [BigInt(a[0]), BigInt(a[1])];
  const deG2 = a => a === null ? null : [f2(BigInt(a[0][0]), BigInt(a[0][1])), f2(BigInt(a[1][0]), BigInt(a[1][1]))];
  const enG1 = p => p === null ? null : [p[0].toString(), p[1].toString()];
  const enG2 = p => p === null ? null : [[p[0][0].toString(), p[0][1].toString()], [p[1][0].toString(), p[1][1].toString()]];

  const api = { P, R, mod, fp, fr, inv, f2, f2mul, f2div, G1, G2, g1add, g1mul, g2add, g2mul, deG1, deG2, enG1, enG2 };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BN254 = api;
})(typeof self !== 'undefined' ? self : this);
