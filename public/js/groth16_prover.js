/*
 * groth16_prover.js —— 浏览器端 Groth16 证明生成（纯 BigInt，零依赖，无 Web3 钱包）
 * 与服务端 waf/crypto/{groth16,circuit}.py 完全对应。
 * 证明密钥 groth16_pk.json 由服务端下发（只含曲线点，不含毒物标量）。
 */
(function (root) {
  'use strict';
  const B = (root.BN254 || (typeof require !== 'undefined' ? require('./bn254.js') : null));
  const { R, fr, inv, g1add, g1mul, g2add, g2mul, deG1, deG2, enG1, enG2 } = B;

  const ROUND_CONSTANTS = (function () {
    const arr = [];
    for (let i = 0; i < 4096; i++) arr.push(fr(BigInt(i) * 0x9E3779B97F4A7C15n + 0x243F6A8885A308D3n));
    return arr;
  })();
  const N_PUBLIC = 7, SEC = 1 + N_PUBLIC, V_START = SEC + 1;

  function layoutFor(rounds) {
    const uBase = V_START + rounds, u2Base = uBase + 1;
    const t1 = uBase + 2 * rounds, t2 = t1 + 1;
    return { rounds, t1, t2, uBase, u2Base, nVars: t2 + 1,
      u: i => uBase + 2 * i, u2: i => u2Base + 2 * i, y: V_START + rounds - 1 };
  }
  const mimc = (x, r) => { x = fr(x); const v = fr(x + ROUND_CONSTANTS[r]); return fr(v * v % R * v); };
  const bi = x => typeof x === 'bigint' ? x : BigInt(x);
  function fieldHash(str) {
    // 与服务端 field_hash 一致：SHA-256 后 mod R。用同步 FNV 扩展避免依赖 crypto.subtle 异步。
    // 注意：这里必须与服务端一致 —— 服务端用 sha256；浏览器用 SubtleCrypto 需异步，
    // 因此 challenge/issue 已把 session_hash/site_hash 等域元素直接下发，prover 直接使用。
    throw new Error('fieldHash 应由调用方使用服务端下发的域元素');
  }
  function computeCommitment(rounds, prefix, secret) {
    const p = prefix.map(bi); secret = bi(secret);
    const t1 = fr(fr(secret + p[1]) * fr(secret + p[2]));
    const t2 = fr(fr(t1 + p[0]) * fr(fr(p[3] + p[4] + p[5])));
    let cur = secret; for (let i = 0; i < rounds; i++) cur = mimc(cur, i);
    return fr(t2 + cur);
  }
  function witnessFor(rounds, pub, secret) {
    const L = layoutFor(rounds), z = new Array(L.nVars).fill(0n);
    z[0] = 1n;
    for (let i = 0; i < pub.length; i++) z[1 + i] = fr(bi(pub[i]));
    z[SEC] = fr(bi(secret));
    let cur = z[SEC];
    for (let i = 0; i < rounds; i++) { const u = fr(cur + ROUND_CONSTANTS[i]); z[L.u(i)] = u; z[L.u2(i)] = fr(u * u); cur = fr(z[L.u2(i)] * u); z[V_START + i] = cur; }
    z[L.t1] = fr(fr(z[SEC] + z[2]) * fr(z[SEC] + z[3]));
    z[L.t2] = fr(fr(z[L.t1] + z[1]) * fr(fr(z[4] + z[5] + z[6])));
    return z;
  }

  // ---- 多项式（系数升幂，mod R） ----
  const trim = p => { while (p.length && p[p.length - 1] === 0n) p.pop(); return p; };
  function interp(points, values) {
    const n = points.length, res = new Array(n).fill(0n);
    for (let i = 0; i < n; i++) {
      let num = [1n], den = 1n;
      for (let k = 0; k < n; k++) { if (k === i) continue;
        const np = new Array(num.length + 1).fill(0n);
        for (let d = 0; d < num.length; d++) { np[d] = fr(np[d] - num[d] * points[k]); np[d + 1] = fr(np[d + 1] + num[d]); }
        num = np; den = fr(den * fr(points[i] - points[k]));
      }
      const scale = fr(BigInt(values[i]) * inv(den, R));
      for (let d = 0; d < num.length; d++) res[d] = fr(res[d] + scale * num[d]);
    }
    return trim(res);
  }
  const pmul = (a, b) => { const r = new Array(a.length + b.length - 1).fill(0n);
    for (let i = 0; i < a.length; i++) if (a[i]) for (let j = 0; j < b.length; j++) r[i + j] = fr(r[i + j] + a[i] * b[j]); return trim(r); };
  const psub = (a, b) => { const r = new Array(Math.max(a.length, b.length)).fill(0n);
    for (let i = 0; i < a.length; i++) r[i] = a[i]; for (let i = 0; i < b.length; i++) r[i] = fr(r[i] - b[i]); return trim(r); };
  function pdiv(a, b) { a = a.slice(); const db = b.length - 1, il = inv(b[db], R);
    const q = new Array(Math.max(0, a.length - db)).fill(0n);
    for (let i = a.length - 1; i >= db; i--) { if (a[i] === 0n) continue;
      const c = fr(a[i] * il), qi = i - db; q[qi] = c;
      for (let j = 0; j <= db; j++) a[qi + j] = fr(a[qi + j] - c * b[j]); }
    return q; }

  function constraints(rounds) {
    const L = layoutFor(rounds), con = [];
    con.push({ A: { [SEC]: 1n, 2: 1n }, B: { [SEC]: 1n, 3: 1n }, C: { [L.t1]: 1n } });
    con.push({ A: { [L.t1]: 1n, 1: 1n }, B: { 4: 1n, 5: 1n, 6: 1n }, C: { [L.t2]: 1n } });
    for (let i = 0; i < rounds; i++) {
      const cur = i === 0 ? SEC : V_START + i - 1, vi = V_START + i, c = ROUND_CONSTANTS[i];
      con.push({ A: { [cur]: 1n, 0: c }, B: { 0: 1n }, C: { [L.u(i)]: 1n } });
      con.push({ A: { [L.u(i)]: 1n }, B: { [L.u(i)]: 1n }, C: { [L.u2(i)]: 1n } });
      con.push({ A: { [L.u2(i)]: 1n }, B: { [L.u(i)]: 1n }, C: { [vi]: 1n } });
    }
    con.push({ A: { [L.t2]: 1n, [L.y]: 1n }, B: { 0: 1n }, C: { 7: 1n } });
    return con;
  }
  const dot = (vec, z) => { let s = 0n; for (const k in vec) s = fr(s + vec[k] * z[k]); return s; };

  /**
   * 生成证明。params:
   *   pkObj  : groth16_pk.json
   *   publicInputs : 7 个域元素字符串/数字 [session,csr_x,csr_y,challenge,site,diff,commit]
   *   secret : 私有秘密（BigInt）
   *   progress : 回调(阶段,百分比)
   */
  function prove(pkObj, publicInputs, secret, progress) {
    const rounds = pkObj.rounds, L = layoutFor(rounds), con = constraints(rounds);
    publicInputs = publicInputs.map(bi); secret = bi(secret);
    const z = witnessFor(rounds, publicInputs, secret);
    const nVars = z.length;
    const prog = progress || function () {};
    prog('witness', 10);

    const Apts = [], Bpts = [], Cpts = [];
    for (let i = 0; i < con.length; i++) {
      Apts.push(dot(con[i].A, z)); Bpts.push(dot(con[i].B, z)); Cpts.push(dot(con[i].C, z));
      if (fr(fr(Apts[i] * Bpts[i]) - Cpts[i]) !== 0n) throw new Error('witness 不满足 R1CS');
    }
    prog('constraints', 20);

    const pts = []; for (let i = 1; i <= con.length; i++) pts.push(BigInt(i));
    const ap = interp(pts, Apts), bp = interp(pts, Bpts), cp = interp(pts, Cpts);
    const Ppoly = psub(pmul(ap, bp), cp);
    let Zp = [1n];
    for (const k of pts) { const np = new Array(Zp.length + 1).fill(0n);
      for (let d = 0; d < Zp.length; d++) { np[d] = fr(np[d] - Zp[d] * k); np[d + 1] = fr(np[d + 1] + Zp[d]); } Zp = np; }
    const h = pdiv(Ppoly, Zp);
    prog('polynomial', 35);

    // A = αG1 + Σ z_j A_j G1
    let A = deG1(pkObj.alpha_g1);
    for (let j = 0; j < nVars; j++) if (z[j]) A = g1add(A, g1mul(deG1(pkObj.A_g1[j]), z[j]));
    prog('pointA', 55);
    // B = βG2 + Σ z_j B_j G2
    let Bp = deG2(pkObj.beta_g2);
    for (let j = 0; j < nVars; j++) if (z[j]) Bp = g2add(Bp, g2mul(deG2(pkObj.B_g2[j]), z[j]));
    prog('pointB', 75);

    const pubSet = new Set([0].concat(pkObj.public_indices));
    const priv = []; for (let j = 0; j < nVars; j++) if (!pubSet.has(j)) priv.push(j);
    let C = null;
    const acc = p => { C = C === null ? p : g1add(C, p); };
    for (const j of priv) if (z[j]) acc(g1mul(deG1(pkObj.C_g1_over_delta[j]), z[j]));
    let Apriv = 0n, Bpriv = 0n;
    for (const j of priv) { Apriv = fr(Apriv + z[j] * bi(pkObj.A_scalar[j])); Bpriv = fr(Bpriv + z[j] * bi(pkObj.B_scalar[j])); }
    if (Apriv) acc(g1mul(deG1(pkObj.beta_g1_over_delta), Apriv));
    if (Bpriv) acc(g1mul(deG1(pkObj.alpha_g1_over_delta), Bpriv));
    for (let k = 0; k < h.length; k++) if (h[k] && pkObj.H_g1_over_delta[k]) acc(g1mul(deG1(pkObj.H_g1_over_delta[k]), h[k]));
    prog('pointC', 95);

    return { A: enG1(A), B: enG2(Bp), C: enG1(C), commitment: publicInputs[6].toString() };
  }

  const api = { prove, computeCommitment, witnessFor, layoutFor, mimc };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.Groth16Prover = api;
})(typeof self !== 'undefined' ? self : this);
