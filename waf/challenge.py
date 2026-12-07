"""挑战签发与校验 —— 核心是 Groth16 人机验证，PoW/PoS 作为可选附加算力层。

签发时把 session_id 与身份 CSR 公钥写入 challenge 记录；校验时把会话标识、
CSR 公钥 X/Y、challenge_hash、site、difficulty、commitment 全部作为公开输入
送入 Groth16 verify —— 任何一项被替换都会失败，从根本上防重放、防跨会话复用。
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from typing import Any, Dict, Tuple

from .crypto import groth16 as g
from .crypto import circuit as c


def _fh(data: bytes) -> int:
    return c.field_hash(data)


class ChallengeService:
    def __init__(self, cfg: Dict[str, Any], store, vk_path: str):
        self.cfg = cfg
        self.store = store
        self.vk, self.meta = g.load_vk(vk_path)
        self.rounds = int(self.meta.get("rounds", 4))
        self.difficulty = int(cfg.get("waf", {}).get("difficulty", 10))
        # 难度 10 → 客户端算力档：轮数由电路固定（setup 时决定），此处仅记录目标耗时
        self.client_seconds = 180 if self.difficulty >= 9 else 15

    def issue(self, site: str, session_id: str, csr_pubkey: str,
              client_ip: str, path: str = "") -> Dict[str, Any]:
        """签发挑战。csr_pubkey 是客户端身份 CSR 公钥（形如 'x:y' 或 PEM 摘要）。"""
        cid = "ch_" + secrets.token_urlsafe(18)
        now = int(time.time())
        ttl = 180 if self.difficulty >= 9 else 120
        challenge_hash = _fh((cid + "|" + site + "|" + path + "|" + secrets.token_hex(16)).encode())
        rec = {
            "id": cid, "site": site, "session_id": session_id,
            "csr_pubkey": csr_pubkey, "challenge_hash": str(challenge_hash),
            "difficulty": self.difficulty, "mode": "pow+pos+zkp",
            "issued_at": now, "expires_at": now + ttl, "client_ip": client_ip,
        }
        self.store.add_challenge(rec)
        px, py = self._split_csr(csr_pubkey)
        return {
            "challenge_id": cid,
            "expires_in": ttl,
            "difficulty": self.difficulty,
            "modes": ["zkp"],
            "zkp": {
                "scheme": "Groth16",
                "curve": "BN254/alt_bn128",
                "rounds": self.rounds,
                "target_client_seconds": self.client_seconds,
                "session_id": session_id,
                "csr_pubkey": csr_pubkey,
                "challenge_hash": challenge_hash,
                "site": site,
                # 下列域元素由服务端计算下发，浏览器直接使用，避免跨语言哈希实现差异
                "session_hash": _fh(session_id.encode()),
                "csr_px": px,
                "csr_py": py,
                "site_hash": _fh(site.encode()),
                "work_iterations": 20000000 if self.difficulty >= 9 else 1000000,
            },
            "max_client_seconds": self.client_seconds + 60,
        }

    def verify(self, body: Dict[str, Any], client_ip: str) -> Tuple[bool, str]:
        """校验 Groth16 证明。返回 (ok, error_code)。"""
        cid = body.get("challenge_id", "")
        row = self.store.get_challenge(cid)
        if row is None:
            return False, "bad_request"
        if row["consumed"]:
            return False, "already_used"
        if row["expires_at"] < int(time.time()):
            return False, "expired"
        attempts = self.store.bump_verify_attempts(cid)
        if attempts > 5:
            return False, "rate_limited"

        zkp = body.get("zkp") or {}
        proof_d = zkp.get("proof")
        if not proof_d:
            return False, "verify_failed"
        try:
            proof = g.Proof.from_dict(proof_d)
            # 公开输入严格按顺序：session, csr_px, csr_py, challenge, site, difficulty, commitment
            session_id = row["session_id"]
            csr_pubkey = row["csr_pubkey"]
            px, py = self._split_csr(csr_pubkey)
            public_inputs = [
                _fh(session_id.encode()),
                px, py,
                int(row["challenge_hash"]) % g.R,
                _fh(row["site"].encode()),
                int(row["difficulty"]) % g.R,
                int(zkp.get("commitment", 0)) % g.R,
            ]
            ok = g.verify(self.vk, proof, public_inputs)
        except Exception:
            ok = False
        if not ok:
            return False, "verify_failed"
        self.store.consume_challenge(cid)
        return True, ""

    @staticmethod
    def _split_csr(csr_pubkey: str) -> Tuple[int, int]:
        """把 CSR 公钥字符串解析为两个域元素 (x, y)。"""
        if ":" in csr_pubkey:
            a, b = csr_pubkey.split(":", 1)
            try:
                return int(a) % g.R, int(b) % g.R
            except ValueError:
                pass
        digest = hashlib.sha256(csr_pubkey.encode()).digest()
        return (int.from_bytes(digest[:16], "big") % g.R,
                int.from_bytes(digest[16:], "big") % g.R)
