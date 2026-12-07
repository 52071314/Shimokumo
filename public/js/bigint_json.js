/*
 * bigint_json.js —— 保留大整数的 JSON 解析（浏览器 JSON.parse 会把 >2^53 的整数
 * 变成浮点从而丢失精度）。Groth16 proving key 的坐标是 254 位整数，必须用本解析器。
 *
 * 思路：把 JSON 中的裸整数 token 转成字符串，再在 revive 阶段转 BigInt。
 */
(function (root) {
  'use strict';
  function parseBigIntJSON(text) {
    // 将 "key": 12345678901234567890 或数组中的裸整数包成字符串
    const safe = text.replace(
      /(-?\d{16,})(?=\s*[,}\]])/g,
      '"$1"'
    );
    return JSON.parse(safe, (key, value) => {
      if (typeof value === 'string' && /^-?\d{16,}$/.test(value)) return BigInt(value);
      return value;
    });
  }
  const api = { parseBigIntJSON };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  else root.BigIntJSON = api;
})(typeof self !== 'undefined' ? self : this);
