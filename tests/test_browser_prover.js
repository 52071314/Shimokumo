/*
 * 浏览器端 prover 跨语言自检（Node 运行）：
 * 用 public/js/* 的 Groth16 prover 生成证明，写出 JSON 供 Python 验证。
 * 用法：node tests/test_browser_prover.js
 */
const fs = require('fs');
const path = require('path');
const root = path.resolve(__dirname, '..');
const BN254 = require(path.join(root, 'public/js/bn254.js'));
const { parseBigIntJSON } = require(path.join(root, 'public/js/bigint_json.js'));
global.self = global;
const GP = require(path.join(root, 'public/js/groth16_prover.js'));

const pk = parseBigIntJSON(fs.readFileSync(path.join(root, 'keys/groth16_pk.json'), 'utf8'));
// 使用固定公开输入（与 Python 测试同源）
const crypto = require('crypto');
function fh(s) { return BigInt('0x' + crypto.createHash('sha256').update(s).digest('hex')) % BN254.R; }
const secret = 123456789n;
const prefix = [fh('session-abc'), fh('csr-x'), fh('csr-y'), fh('challenge-1'), fh('shop.example.com'), 10n];
const commit = GP.computeCommitment(pk.rounds, prefix, secret);
const pub = prefix.concat([commit]);
const proof = GP.prove(pk, pub, secret, () => {});
const out = { proof: { A: proof.A, B: proof.B, C: proof.C }, public_inputs: pub.map(x => x.toString()) };
fs.writeFileSync('/tmp/browser_proof.json', JSON.stringify(out));
console.log('[✓] 浏览器 prover 生成证明完成，写入 /tmp/browser_proof.json');
