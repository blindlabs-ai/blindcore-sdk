"""Encrypted serving wrapper for the 496,604-parameter looped business reasoning model."""

from __future__ import annotations

import hashlib
import math
import os
import struct
import time
from pathlib import Path
from typing import Any, Sequence

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

try:
    from .blindcore_sdk import (
        BlindClientPlweKey,
        BlindCoreClient,
        crt6_pack_lanes as pack_batch_lanes,
        crt6_unpack_lanes as unpack_batch_lanes,
        pack_ternary_b5 as pack_compressed_weights,
        verify_blind_receipt,
    )
except ImportError:
    from blindcore_sdk import (
        BlindClientPlweKey,
        BlindCoreClient,
        crt6_pack_lanes as pack_batch_lanes,
        crt6_unpack_lanes as unpack_batch_lanes,
        pack_ternary_b5 as pack_compressed_weights,
        verify_blind_receipt,
    )


VOCAB: tuple[str, ...] = (
    "PAD",          # 0
    "SQUELCH",      # 1
    "DOM_BIZ",      # 2
    "DOM_MEET",     # 3
    "DOM_JEV",      # 4
    "DOM_LOGIC",    # 5
    "ENT_CFO",      # 6
    "ENT_OPS",      # 7
    "ENT_LEGAL",    # 8
    "ENT_ENG",      # 9
    "ENT_SALES",    # 10
    "ENT_SEC",      # 11
    "VAL_0",        # 12
    "VAL_1",        # 13
    "VAL_2",        # 14
    "VAL_3",        # 15
    "VAL_4",        # 16
    "VAL_5",        # 17
    "VAL_6",        # 18
    "VAL_7",        # 19
    "OP_ADD1",      # 20
    "OP_ADD2",      # 21
    "OP_SUB1",      # 22
    "OP_XOR3",      # 23
    "TAG_0",        # 24
    "TAG_1",        # 25
    "TAG_2",        # 26
    "TAG_3",        # 27
    "TAG_4",        # 28
    "TAG_5",        # 29
    "COND_OK",      # 30
    "COND_RISK",    # 31
    "ACT_APPROVE",  # 32
    "ACT_RENEG",    # 33
    "ACT_ESCALATE", # 34
    "ACT_DEFER",    # 35
    "ACT_INVEST",   # 36
    "ACT_CUT",      # 37
    "ACT_VERIFY",   # 38
    "ACT_REJECT",   # 39
    "PRI_P0",       # 40
    "PRI_P1",       # 41
    "PRI_P2",       # 42
    "PRI_P3",       # 43
    "CHK_EVEN",     # 44
    "CHK_ODD",      # 45
    "CORRUPT",      # 46
    "SEP",          # 47
    "DOM_ACQ",      # 48
)
TOK2ID: dict[str, int] = {tok: idx for idx, tok in enumerate(VOCAB)}
VOCAB_SIZE = len(VOCAB)
PREFIX_LEN = 20
K_LOOKAHEAD = 4
PAD_ID = TOK2ID["PAD"]
SQUELCH_ID = TOK2ID["SQUELCH"]
MAX_ACT_AMP = 7
MAX_BATCH_LANES = 6

_DOMAIN_ALIASES: dict[str, str] = {
    "DOM_BIZ": "DOM_BIZ",
    "BIZ": "DOM_BIZ",
    "BUSINESS": "DOM_BIZ",
    "DOM_MEET": "DOM_MEET",
    "MEET": "DOM_MEET",
    "MEETING": "DOM_MEET",
    "DOM_JEV": "DOM_JEV",
    "JEV": "DOM_JEV",
    "DOM_LOGIC": "DOM_LOGIC",
    "LOGIC": "DOM_LOGIC",
    "DOM_ACQ": "DOM_ACQ",
    "ACQ": "DOM_ACQ",
    "ACQUISITION": "DOM_ACQ",
}

_ENTITY_NAMES: tuple[str, ...] = ("CFO", "OPS", "LEGAL", "ENG", "SALES", "SEC")
_OP_NAMES: tuple[str, ...] = ("OP_ADD1", "OP_ADD2", "OP_SUB1", "OP_XOR3")

_ACTION_LABELS: dict[str, str] = {
    "ACT_APPROVE": "APPROVE_PROPOSAL",
    "ACT_RENEG": "RENEGOTIATE_TERMS",
    "ACT_ESCALATE": "ESCALATE_REVIEW",
    "ACT_DEFER": "DEFER_ACTION",
    "ACT_INVEST": "INVEST_CAPITAL",
    "ACT_CUT": "CUT_EXPENSE",
    "ACT_VERIFY": "VERIFY_CONTROLS",
    "ACT_REJECT": "REJECT_PROPOSAL",
    "SQUELCH": "INSUFFICIENT SIGNAL",
}

_PRIORITY_LABELS: dict[str, str] = {
    "PRI_P0": "P0 (Critical)",
    "PRI_P1": "P1 (High)",
    "PRI_P2": "P2 (Standard)",
    "PRI_P3": "P3 (Low)",
    "SQUELCH": "ABSTAIN",
}

_OWNER_LABELS: dict[str, str] = {
    "ENT_CFO": "CFO",
    "ENT_OPS": "Operations",
    "ENT_LEGAL": "Legal Counsel",
    "ENT_ENG": "Engineering",
    "ENT_SALES": "Revenue / Sales",
    "ENT_SEC": "Security",
}

_RECEIPT_DOMAIN_HEX = b"BLINDCORE_BLIND_TERNARY_INFER_V1".hex()
_RECEIPT_DOMAIN_COMPACT_HEX = b"BLINDCORE_BLIND_TERNARY_INFER_COMPACT_V1".hex()


class _RMSNorm(nn.Module):
    def __init__(self, dim: int, eps: float = 1e-6) -> None:
        super().__init__()
        self.eps = eps
        self.weight = nn.Parameter(torch.ones(dim))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        inv_rms = torch.rsqrt(x.pow(2).mean(dim=-1, keepdim=True) + self.eps)
        return x * inv_rms * self.weight


class _SubThresholdGateAct(nn.Module):
    def __init__(self, init_kc: float = 0.15, init_beta: float = 3.0) -> None:
        super().__init__()
        self.raw_kc = nn.Parameter(torch.tensor(math.log(math.exp(init_kc) - 1.0)))
        self.raw_beta = nn.Parameter(torch.tensor(math.log(math.exp(init_beta) - 1.0)))

    def forward(self, u: torch.Tensor) -> torch.Tensor:
        kc = F.softplus(self.raw_kc) + 1e-4
        beta = F.softplus(self.raw_beta) + 0.5
        s_sq = (u * u).mean(dim=-1, keepdim=True)
        kc_sq = kc * kc
        res = F.relu(1.0 - kc_sq / (s_sq + kc_sq + 1e-6))
        g = torch.sigmoid(beta * (s_sq - kc_sq)) * torch.sqrt(res + 1e-8)
        return g * u


class _RadialProjectionAct(nn.Module):
    def __init__(self, dim: int, init_alpha: float = 2.5) -> None:
        super().__init__()
        self.raw_alpha = nn.Parameter(torch.tensor(math.log(math.exp(init_alpha) - 1.0)))
        self.gain = nn.Parameter(torch.ones(dim))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        alpha = F.softplus(self.raw_alpha) + 0.25
        l1_rad = (x.abs().mean(dim=-1, keepdim=True) + 1e-6).detach()
        x_norm = x / l1_rad
        y = x_norm / torch.sqrt(1.0 + (x_norm / alpha).pow(2))
        return y * self.gain


class _RotaryPosEmbedding(nn.Module):
    def __init__(self, d_head: int, max_seq_len: int = 32, base: float = 1000.0) -> None:
        super().__init__()
        inv_freq = 1.0 / (base ** (torch.arange(0, d_head, 2, dtype=torch.float32) / d_head))
        t = torch.arange(max_seq_len, dtype=torch.float32)
        freqs = torch.outer(t, inv_freq)
        self.register_buffer("cos_cached", freqs.cos(), persistent=False)
        self.register_buffer("sin_cached", freqs.sin(), persistent=False)

    def forward(self, q: torch.Tensor, k: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        tq, tk = q.shape[2], k.shape[2]
        cos_q = self.cos_cached[:tq].unsqueeze(0).unsqueeze(0)
        sin_q = self.sin_cached[:tq].unsqueeze(0).unsqueeze(0)
        cos_k = self.cos_cached[:tk].unsqueeze(0).unsqueeze(0)
        sin_k = self.sin_cached[:tk].unsqueeze(0).unsqueeze(0)
        return self._rotate(q, cos_q, sin_q), self._rotate(k, cos_k, sin_k)

    @staticmethod
    def _rotate(x: torch.Tensor, cos: torch.Tensor, sin: torch.Tensor) -> torch.Tensor:
        half = x.shape[-1] // 2
        x1, x2 = x[..., :half], x[..., half:]
        return torch.cat([x1 * cos - x2 * sin, x1 * sin + x2 * cos], dim=-1)


class _LoopedTransformerBlock(nn.Module):
    def __init__(self, d_model: int = 128, n_heads: int = 4, d_ff: int = 256) -> None:
        super().__init__()
        self.d_model = d_model
        self.n_heads = n_heads
        self.d_head = d_model // n_heads

        self.rms1 = _RMSNorm(d_model)
        self.qkv = nn.Linear(d_model, 3 * d_model, bias=False)
        self.proj = nn.Linear(d_model, d_model, bias=False)
        self.rms2 = _RMSNorm(d_model)
        self.w_gate = nn.Linear(d_model, d_ff, bias=False)
        self.w_up = nn.Linear(d_model, d_ff, bias=False)
        self.w_down = nn.Linear(d_ff, d_model, bias=False)
        self.rope = _RotaryPosEmbedding(self.d_head, max_seq_len=32, base=1000.0)
        self.loop_mod = nn.Linear(d_model, 4 * d_model, bias=True)

        self.sink_logit = nn.Parameter(torch.full((1, n_heads, 1, 1), math.log(float(PREFIX_LEN))))
        self.raw_attn_gain = nn.Parameter(torch.full((1, n_heads, 1, 1), 0.7))
        # Attribute names match checkpoint state_dict keys.
        self.kuramoto_act = _SubThresholdGateAct(init_kc=0.15, init_beta=3.0)
        self.radial_act = _RadialProjectionAct(d_ff, init_alpha=2.5)

    def forward(
        self,
        x: torch.Tensor,
        loop_cond: torch.Tensor | None = None,
        attn_mask: torch.Tensor | None = None,
    ) -> torch.Tensor:
        b, t, d = x.shape
        if loop_cond is not None:
            mod = self.loop_mod(loop_cond).reshape(1, 1, 4, d)
            g1, b1, g2, b2 = mod[:, :, 0], mod[:, :, 1], mod[:, :, 2], mod[:, :, 3]
            h = self.rms1(x) * (1.0 + g1) + b1
        else:
            g2 = None
            b2 = None
            h = self.rms1(x)

        qkv = self.qkv(h).reshape(b, t, 3, self.n_heads, self.d_head)
        q = qkv[:, :, 0].transpose(1, 2)
        k = qkv[:, :, 1].transpose(1, 2)
        v = qkv[:, :, 2].transpose(1, 2)

        q_rot, k_rot = self.rope(q, k)
        scores = torch.matmul(q_rot, k_rot.transpose(-2, -1)) / math.sqrt(self.d_head)
        scores = scores * (F.softplus(self.raw_attn_gain) + 0.5)
        if attn_mask is not None:
            scores = scores + attn_mask

        sink = self.sink_logit.expand(b, -1, t, 1)
        attn = F.softmax(torch.cat([scores, sink], dim=-1), dim=-1)[..., :-1]
        out = torch.matmul(attn, v).transpose(1, 2).contiguous().reshape(b, t, d)
        x = x + self.proj(out)

        h2 = self.rms2(x)
        if g2 is not None and b2 is not None:
            h2 = h2 * (1.0 + g2) + b2

        u_gate = self.kuramoto_act(F.silu(self.w_gate(h2)))
        u_rad = self.radial_act(self.w_up(h2))
        return x + self.w_down(u_gate * u_rad)


class _SignalConfidenceGate(nn.Module):
    def __init__(self, d_model: int = 128, n_osc: int = 16) -> None:
        super().__init__()
        self.n_osc = n_osc
        self.osc_proj = nn.Linear(d_model, 2 * n_osc, bias=False)
        self.gain_proj = nn.Linear(d_model, 1)
        self.detune_proj = nn.Linear(d_model, 1)
        self.k_proj = nn.Linear(d_model, 1)
        self.raw_temp = nn.Parameter(torch.tensor(0.0))

    def forward(self, h_pref: torch.Tensor, h_slots: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        b, p, _ = h_pref.shape
        h_pool = h_slots.mean(dim=1)

        z_pref = F.normalize(self.osc_proj(h_pref).reshape(b, p, self.n_osc, 2), dim=-1)
        z_slot = F.normalize(self.osc_proj(h_pool).reshape(b, 1, self.n_osc, 2), dim=-1)
        phase_coh = (z_pref * z_slot).sum(dim=-1).mean(dim=-1)

        gain = F.softplus(self.gain_proj(h_pref).squeeze(-1)) + 0.1
        detune = self.detune_proj(h_pref).squeeze(-1) - self.detune_proj(h_pool)
        s_ctx = (gain.pow(2) / (detune.pow(2) + 0.25)).mean(dim=-1)

        coh_gate = torch.sigmoid(2.0 * phase_coh.mean(dim=-1))
        k_coup = (F.softplus(self.k_proj(h_pool).squeeze(-1)) + 0.05) * coh_gate
        eta = k_coup.pow(2) * s_ctx

        eta_pos = F.relu(eta) + 1e-6
        r_coh = torch.sqrt(F.relu(1.0 - 1.0 / eta_pos) + 1e-12)
        return eta, r_coh


class _CompressedReadoutHead(nn.Module):
    def __init__(self, in_proj_dim: int = 64, k_slots: int = 4, vocab_size: int = VOCAB_SIZE) -> None:
        super().__init__()
        self.in_proj_dim = in_proj_dim
        self.k_slots = k_slots
        self.vocab_size = vocab_size
        self.weight = nn.Parameter(torch.zeros(k_slots, vocab_size, in_proj_dim))
        self.raw_scale = nn.Parameter(torch.tensor(-3.2))

    def quantize_hidden(self, h: torch.Tensor) -> torch.Tensor:
        bounded = F.hardtanh(h, min_val=-float(MAX_ACT_AMP), max_val=float(MAX_ACT_AMP))
        return torch.round(bounded)

    def quantize_weights(self) -> torch.Tensor:
        mean_abs = self.weight.abs().mean(dim=-1, keepdim=True)
        thresh = 0.5 * (F.relu(mean_abs - 1e-4) + 1e-4)
        return torch.where(
            self.weight > thresh,
            torch.ones_like(self.weight),
            torch.where(self.weight < -thresh, -torch.ones_like(self.weight), torch.zeros_like(self.weight)),
        )

    def scale(self) -> torch.Tensor:
        return 0.02 + 2.48 * torch.sigmoid(self.raw_scale)

    def forward_slots(self, h_slots: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        h_q = self.quantize_hidden(h_slots)
        w_q = self.quantize_weights()
        int_logits = torch.einsum("bkd,kvd->bkv", h_q, w_q)
        return int_logits * self.scale(), int_logits, h_q

    def export_block_diag(self) -> np.ndarray:
        with torch.no_grad():
            w_np = self.quantize_weights().cpu().numpy().astype(np.int64)
        out_dim = self.k_slots * self.vocab_size
        in_dim = self.k_slots * self.in_proj_dim
        full_w = np.zeros((out_dim, in_dim), dtype=np.int64)
        for k in range(self.k_slots):
            r0, r1 = k * self.vocab_size, (k + 1) * self.vocab_size
            c0, c1 = k * self.in_proj_dim, (k + 1) * self.in_proj_dim
            full_w[r0:r1, c0:c1] = w_np[k]
        return full_w


class _LoopedMiniModel(nn.Module):
    def __init__(
        self,
        vocab_size: int = VOCAB_SIZE,
        d_model: int = 128,
        readout_dim: int = 64,
        n_heads: int = 4,
        d_ff: int = 256,
        max_loops: int = 4,
        k_lookahead: int = K_LOOKAHEAD,
        squelch_threshold: float = 0.45,
    ) -> None:
        super().__init__()
        self.vocab_size = vocab_size
        self.d_model = d_model
        self.readout_dim = readout_dim
        self.n_heads = n_heads
        self.d_ff = d_ff
        self.max_loops = max_loops
        self.k_lookahead = k_lookahead
        self.squelch_threshold = squelch_threshold

        self.tok_emb = nn.Embedding(vocab_size, d_model)
        self.pos_emb = nn.Embedding(PREFIX_LEN + k_lookahead, d_model)
        self.slot_emb = nn.Parameter(torch.zeros(1, k_lookahead, d_model))
        self.loop_emb = nn.Parameter(torch.zeros(max_loops, d_model))
        self.kappa_logit = nn.Parameter(torch.tensor(-1.1))

        self.prefix_prep = _LoopedTransformerBlock(d_model=d_model, n_heads=n_heads, d_ff=d_ff)
        self.block = _LoopedTransformerBlock(d_model=d_model, n_heads=n_heads, d_ff=d_ff)
        self.out_rms = _RMSNorm(d_model)
        self.to_readout = nn.Linear(d_model, readout_dim)
        self.readout = _CompressedReadoutHead(in_proj_dim=readout_dim, k_slots=k_lookahead, vocab_size=vocab_size)
        self.squelch_gate = _SignalConfidenceGate(d_model=d_model, n_osc=16)

        mask = torch.zeros(PREFIX_LEN + k_lookahead, PREFIX_LEN + k_lookahead)
        mask[:PREFIX_LEN, PREFIX_LEN:] = float("-inf")
        self.register_buffer("prefix_lm_mask", mask)

    @torch.inference_mode()
    def forward_backbone(self, prefix_ids: torch.Tensor, loops: int | None = None) -> dict[str, torch.Tensor]:
        r_steps = self.max_loops if loops is None else int(loops)
        b, p_len = prefix_ids.shape
        device = prefix_ids.device

        p_pos = torch.arange(p_len, device=device).unsqueeze(0)
        x_pref0 = self.tok_emb(prefix_ids) + 0.5 * self.pos_emb(p_pos)
        x_pref0 = self.prefix_prep(x_pref0, loop_cond=None)

        s_pos = torch.arange(p_len, p_len + self.k_lookahead, device=device).unsqueeze(0)
        x_slots = self.slot_emb.expand(b, -1, -1) + 0.5 * self.pos_emb(s_pos)

        kappa = torch.sigmoid(self.kappa_logit)
        mask = self.prefix_lm_mask[: p_len + self.k_lookahead, : p_len + self.k_lookahead]
        x = torch.cat([x_pref0, x_slots], dim=1)

        for r in range(r_steps):
            x_pref_anc = x[:, :p_len] + kappa * (x_pref0 - x[:, :p_len])
            x_in = torch.cat([x_pref_anc, x[:, p_len:]], dim=1)
            x = self.block(x_in, loop_cond=self.loop_emb[r], attn_mask=mask)

        h_all = self.out_rms(x)
        h_pref = h_all[:, :p_len, :]
        h_slots = h_all[:, p_len:, :]
        h_proj = self.to_readout(h_slots) * 2.5
        logits, int_logits, h_q = self.readout.forward_slots(h_proj)
        eta, r_coh = self.squelch_gate(h_pref, h_slots)
        return {
            "logits": logits,
            "int_logits": int_logits,
            "h_q": h_q,
            "eta": eta,
            "r_coh": r_coh,
        }


def _compute_receipt_digest(
    model_id: str,
    in_dim: int,
    out_dim: int,
    weights_bytes: bytes,
    inputs_hex: list[str],
    outputs_hex: list[str],
    *,
    compact_rx: bool = False,
) -> bytes:
    if not (0 <= in_dim <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("in_dim out of u64 range")
    if not (0 <= out_dim <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("out_dim out of u64 range")
    h = hashlib.sha256()
    h.update(bytes.fromhex(_RECEIPT_DOMAIN_COMPACT_HEX if compact_rx else _RECEIPT_DOMAIN_HEX))
    mid = model_id.encode("utf-8")
    h.update(struct.pack("<Q", len(mid)) + mid)
    h.update(struct.pack("<QQ", in_dim, out_dim))
    h.update(struct.pack("<Q", len(weights_bytes)) + weights_bytes)
    for hx in inputs_hex:
        raw = bytes.fromhex(hx)
        h.update(struct.pack("<Q", len(raw)) + raw)
    for hx in outputs_hex:
        raw = bytes.fromhex(hx)
        h.update(struct.pack("<Q", len(raw)) + raw)
    return h.digest()


def _parse_tag(raw: Any) -> int:
    if isinstance(raw, int):
        return TOK2ID[f"TAG_{raw % 6}"]
    s = str(raw).strip().upper()
    if s.startswith("TAG_") and s[4:].isdigit():
        return TOK2ID[f"TAG_{int(s[4:]) % 6}"]
    if s.isdigit():
        return TOK2ID[f"TAG_{int(s) % 6}"]
    raise ValueError(f"Unsupported tag value: {raw!r}")


def _parse_val(raw: Any) -> int:
    if isinstance(raw, int):
        return TOK2ID[f"VAL_{raw % 8}"]
    s = str(raw).strip().upper()
    if s.startswith("VAL_") and s[4:].isdigit():
        return TOK2ID[f"VAL_{int(s[4:]) % 8}"]
    if s.isdigit():
        return TOK2ID[f"VAL_{int(s) % 8}"]
    raise ValueError(f"Unsupported numeric token value: {raw!r}")


def _parse_entity(raw: Any) -> int:
    if isinstance(raw, int):
        return TOK2ID[f"ENT_{_ENTITY_NAMES[raw % 6]}"]
    s = str(raw).strip().upper()
    if s in TOK2ID and s.startswith("ENT_"):
        return TOK2ID[s]
    if f"ENT_{s}" in TOK2ID:
        return TOK2ID[f"ENT_{s}"]
    raise ValueError(f"Unsupported entity value: {raw!r}")


def _parse_op(raw: Any) -> int:
    if isinstance(raw, int):
        return TOK2ID[_OP_NAMES[raw % 4]]
    s = str(raw).strip().upper()
    if s in TOK2ID and s.startswith("OP_"):
        return TOK2ID[s]
    if f"OP_{s}" in TOK2ID:
        return TOK2ID[f"OP_{s}"]
    raise ValueError(f"Unsupported operator value: {raw!r}")


def _parse_domain(raw: Any) -> str:
    s = str(raw).strip().upper()
    if s in _DOMAIN_ALIASES:
        return _DOMAIN_ALIASES[s]
    raise ValueError(f"Unsupported domain: {raw!r}")


class BlindLoopedModelServer:
    """
    Client-side encrypted serving wrapper for the trained 496,604-parameter
    looped reasoning transformer.

    Runs the local hidden backbone on CPU, encrypts 6-query batches locally,
    executes the compressed readout layer through BlindCoreClient.blind_infer,
    verifies the NSAU0001 receipt, and returns decrypted business decisions with
    confidence scoring and noisy-input abstention ("INSUFFICIENT SIGNAL").
    """

    def __init__(
        self,
        checkpoint_path: str | Path | None = None,
        *,
        max_loops: int = 4,
        num_threads: int | None = None,
    ) -> None:
        if num_threads is not None:
            torch.set_num_threads(max(1, int(num_threads)))
        else:
            torch.set_num_threads(min(8, os.cpu_count() or 1))

        default_ckpt = Path(__file__).resolve().parent.parent / "models" / "looped_mini_v2_r4_lsl.pt"
        self.checkpoint_path = Path(checkpoint_path) if checkpoint_path is not None else default_ckpt
        if not self.checkpoint_path.is_file():
            raise FileNotFoundError(f"Checkpoint not found: {self.checkpoint_path}")

        self.max_loops = int(max_loops)
        self.model = _LoopedMiniModel(max_loops=4)
        state = torch.load(str(self.checkpoint_path), map_location="cpu", weights_only=True)
        self.model.load_state_dict(state, strict=True)
        self.model.eval()

        self.param_count = int(sum(p.numel() for p in self.model.parameters()))
        self.readout_weights = self.model.readout.export_block_diag()
        self.out_dim, self.in_dim = int(self.readout_weights.shape[0]), int(self.readout_weights.shape[1])
        self.nnz_weights = int(np.count_nonzero(self.readout_weights))
        self.readout_weights_b5 = pack_compressed_weights([int(v) for v in self.readout_weights.reshape(-1)])
        self.compressed_weight_bytes = len(self.readout_weights_b5)
        self.fp16_weight_bytes = self.in_dim * self.out_dim * 2
        self.readout_scale = float(self.model.readout.scale().item())

    def encode_query(self, query: dict[str, Any] | Sequence[int] | str) -> list[int]:
        """Encode a structured business reasoning query into a 20-token ID prefix."""
        if isinstance(query, str):
            parts = [p.strip() for p in query.replace(",", " ").split() if p.strip()]
            if parts and all(p.upper() in TOK2ID for p in parts):
                ids = [TOK2ID[p.upper()] for p in parts[:PREFIX_LEN]]
                while len(ids) < PREFIX_LEN:
                    ids.append(PAD_ID)
                return ids
            lowered = query.lower()
            dom = "DOM_BIZ"
            if any(k in lowered for k in ("meet", "agenda", "board", "audit", "compliance")):
                dom = "DOM_MEET"
            elif any(k in lowered for k in ("jev", "what-if", "scenario", "expected value")):
                dom = "DOM_JEV"
            elif any(k in lowered for k in ("acq", "acquisition", "m&a", "arr", "loi", "buyout")):
                dom = "DOM_ACQ"
            elif any(k in lowered for k in ("logic", "verify", "policy", "rule")):
                dom = "DOM_LOGIC"
            corrupt = any(k in lowered for k in ("corrupt", "noise", "garbled", "missing", "invalid"))
            digest = hashlib.sha256(query.encode("utf-8")).digest()
            ent = digest[0] % 6
            start_tag = digest[1] % 6
            t1 = (start_tag + 1) % 6
            t2 = (start_tag + 2) % 6
            t3 = (start_tag + 3) % 6
            cond_ok = "risk" not in lowered and "hold" not in lowered and "delay" not in lowered
            edges = [
                (start_tag, digest[2] % 4, t1),
                (t1, digest[3] % 4, t2),
                (t2, digest[4] % 4, t3),
            ]
            return self.encode_query({
                "domain": dom,
                "hops": 3,
                "start_tag": start_tag,
                "start_val": digest[5] % 8,
                "entity": ent,
                "condition": "OK" if cond_ok else "RISK",
                "extra_val": digest[6] % 8,
                "corrupt": corrupt,
                "edges": edges,
            })

        if not isinstance(query, dict):
            ids = [int(v) for v in query]
            if len(ids) != PREFIX_LEN:
                raise ValueError(f"Expected {PREFIX_LEN} token IDs, got {len(ids)}")
            if any(v < 0 or v >= VOCAB_SIZE for v in ids):
                raise ValueError(f"Token ID out of range [0, {VOCAB_SIZE - 1}]")
            return ids

        if "prefix_ids" in query:
            return self.encode_query(query["prefix_ids"])

        dom = _parse_domain(query.get("domain", "DOM_BIZ"))
        hops_raw = int(query.get("hops", 3))
        chain_hops = 3 if hops_raw == 4 else max(1, min(3, hops_raw))
        start_tag = query.get("start_tag", 0)
        start_val = query.get("start_val", 0)
        entity = query.get("entity", "CFO")
        extra_val = query.get("extra_val", 0)
        corrupt = bool(query.get("corrupt", False))

        cond_raw = query.get("condition", "COND_OK")
        if isinstance(cond_raw, bool):
            cond_tok = TOK2ID["COND_OK"] if cond_raw else TOK2ID["COND_RISK"]
        else:
            cs = str(cond_raw).strip().upper()
            cond_tok = TOK2ID["COND_OK"] if cs in ("OK", "COND_OK", "TRUE", "1") else TOK2ID["COND_RISK"]

        edges = list(query.get("edges", []))
        e_flat: list[int] = []
        for edge in edges[:3]:
            src, op, dst = edge
            e_flat.extend([_parse_tag(src), _parse_op(op), _parse_tag(dst), TOK2ID["SEP"]])
        while len(e_flat) < 12:
            e_flat.append(PAD_ID)

        prefix = [
            TOK2ID[dom],
            _parse_val(chain_hops),
            _parse_tag(start_tag),
            _parse_val(start_val),
            _parse_entity(entity),
            cond_tok,
            _parse_val(extra_val),
            TOK2ID["CORRUPT"] if corrupt else TOK2ID["SEP"],
            *e_flat[:12],
        ]
        return prefix

    @staticmethod
    def format_decision(
        tokens: Sequence[str],
        *,
        confidence: float,
        squelched: bool,
    ) -> dict[str, Any]:
        """Format 4 predicted tokens and gate state into a business verdict."""
        tok_list = list(tokens)
        abstained = bool(squelched) or ("SQUELCH" in tok_list)
        if abstained:
            return {
                "abstained": True,
                "action": "INSUFFICIENT SIGNAL",
                "priority": "ABSTAIN",
                "owner": "N/A",
                "integrity_tag": "ABSTAIN",
                "decision": "INSUFFICIENT SIGNAL (Abstained on ambiguous/noisy input)",
                "confidence": 0.0 if squelched else round(float(confidence), 4),
                "tokens": ["SQUELCH", "SQUELCH", "SQUELCH", "SQUELCH"] if squelched else tok_list,
            }

        act_tok, pri_tok, own_tok, chk_tok = (tok_list + ["PAD"] * 4)[:4]
        action = _ACTION_LABELS.get(act_tok, act_tok)
        priority = _PRIORITY_LABELS.get(pri_tok, pri_tok)
        owner = _OWNER_LABELS.get(own_tok, own_tok)
        chk = "EVEN" if chk_tok == "CHK_EVEN" else ("ODD" if chk_tok == "CHK_ODD" else chk_tok)
        decision = f"{action} | Priority={priority} | Owner={owner} | Parity={chk}"
        return {
            "abstained": False,
            "action": action,
            "priority": priority,
            "owner": owner,
            "integrity_tag": chk,
            "decision": decision,
            "confidence": round(float(confidence), 4),
            "tokens": tok_list,
        }

    def run_cpu_backbone(
        self,
        prefix_ids: Sequence[Sequence[int]] | torch.Tensor,
        *,
        loops: int | None = None,
    ) -> dict[str, Any]:
        """Run the trained model on CPU and return quantized readout features and references."""
        x = prefix_ids if isinstance(prefix_ids, torch.Tensor) else torch.tensor(prefix_ids, dtype=torch.long)
        r_steps = self.max_loops if loops is None else int(loops)
        t0 = time.perf_counter()
        out = self.model.forward_backbone(x, loops=r_steps)
        probs = F.softmax(out["logits"], dim=-1)
        max_p, preds = probs.max(dim=-1)
        eff_conf = out["r_coh"] * max_p.mean(dim=-1)
        squelched = (
            (out["eta"] <= 1.0)
            | (eff_conf <= self.model.squelch_threshold)
            | (preds == SQUELCH_ID).any(dim=-1)
        )
        cpu_ms = (time.perf_counter() - t0) * 1000.0
        b = int(x.shape[0])
        return {
            "h_q": out["h_q"].cpu().numpy().astype(np.int64).reshape(b, self.in_dim),
            "ref_int_logits": out["int_logits"].cpu().numpy().astype(np.int64).reshape(b, self.out_dim),
            "ref_preds": preds.cpu().numpy().astype(np.int64),
            "confidence": eff_conf.cpu().numpy().astype(np.float64),
            "squelched": squelched.cpu().numpy().astype(bool),
            "cpu_ms": cpu_ms,
            "cpu_tok_per_sec": (b * K_LOOKAHEAD) / max(cpu_ms / 1000.0, 1e-9),
        }

    def benchmark_cpu_throughput(
        self,
        queries: Sequence[dict[str, Any] | Sequence[int] | str],
        *,
        repeats: int = 8,
        loops: int | None = None,
    ) -> dict[str, Any]:
        """Measure warm CPU throughput (tok/s) on a query batch."""
        prefixes = [self.encode_query(q) for q in queries]
        x = torch.tensor(prefixes, dtype=torch.long)
        r_steps = self.max_loops if loops is None else int(loops)
        _ = self.model.forward_backbone(x, loops=r_steps)
        t0 = time.perf_counter()
        for _ in range(max(1, repeats)):
            _ = self.run_cpu_backbone(x, loops=r_steps)
        avg_ms = ((time.perf_counter() - t0) / max(1, repeats)) * 1000.0
        total_toks = len(prefixes) * K_LOOKAHEAD
        return {
            "n_queries": len(prefixes),
            "tokens_per_query": K_LOOKAHEAD,
            "avg_ms": round(avg_ms, 3),
            "tok_per_sec": round(total_toks / max(avg_ms / 1000.0, 1e-9), 1),
        }

    def infer_encrypted_batch(
        self,
        queries: Sequence[dict[str, Any] | Sequence[int] | str],
        *,
        client: BlindCoreClient,
        key: BlindClientPlweKey,
        model_id: str = "looped_mini_v2_r4_lsl",
        loops: int | None = None,
        include_raw_artifacts: bool = False,
        compact_rx: bool = False,
    ) -> dict[str, Any]:
        """
        Execute a batch of up to 6 confidential queries through live BlindCore inference.

        Runs the hidden backbone locally on CPU, encrypts all 256 readout input activations
        client-side, invokes POST /api/v1/blind/infer, verifies the NSAU0001 receipt,
        decrypts the 196 output values locally with max_abs_err == 0, and returns
        structured decisions and throughput telemetry.
        """
        n_active = len(queries)
        if n_active < 1 or n_active > MAX_BATCH_LANES:
            raise ValueError(f"Batch size must be between 1 and {MAX_BATCH_LANES}, got {n_active}")

        prefixes: list[list[int]] = []
        prompts: list[str] = []
        domains: list[str] = []
        for idx, q in enumerate(queries):
            prefixes.append(self.encode_query(q))
            if isinstance(q, dict):
                prompts.append(str(q.get("prompt", f"Query {idx + 1}")))
                domains.append(_parse_domain(q.get("domain", VOCAB[prefixes[-1][0]])))
            elif isinstance(q, str):
                prompts.append(q)
                domains.append(VOCAB[prefixes[-1][0]])
            else:
                prompts.append(f"Token Query {idx + 1}")
                domains.append(VOCAB[prefixes[-1][0]])

        pad_prefix = [PAD_ID] * PREFIX_LEN
        while len(prefixes) < MAX_BATCH_LANES:
            prefixes.append(pad_prefix)

        cpu_out = self.run_cpu_backbone(prefixes, loops=loops)
        feat_mat = cpu_out["h_q"]
        ref_mat = cpu_out["ref_int_logits"]
        ref_preds = cpu_out["ref_preds"]
        conf_arr = cpu_out["confidence"]
        sq_arr = cpu_out["squelched"]

        t_enc0 = time.perf_counter()
        inputs_hex = [
            key.encrypt_int_hex(pack_batch_lanes([int(feat_mat[lane, j]) for lane in range(MAX_BATCH_LANES)]))
            for j in range(self.in_dim)
        ]
        encrypt_ms = (time.perf_counter() - t_enc0) * 1000.0

        t_net0 = time.perf_counter()
        resp = client.blind_infer(
            model_id=model_id,
            in_dim=self.in_dim,
            out_dim=self.out_dim,
            weights_b5=self.readout_weights_b5,
            inputs_hex=inputs_hex,
            compact_rx=compact_rx,
        )
        client_rtt_ms = (time.perf_counter() - t_net0) * 1000.0

        out_frames_hex = resp["outputs_compact_hex"] if compact_rx else resp["outputs_hex"]
        digest = _compute_receipt_digest(
            model_id,
            self.in_dim,
            self.out_dim,
            self.readout_weights_b5,
            inputs_hex,
            out_frames_hex,
            compact_rx=compact_rx,
        )
        receipt_ok = bool(verify_blind_receipt(resp, resp["receipt_op"], model_id, self.out_dim, digest))
        if not receipt_ok:
            raise RuntimeError(f"Cryptographic receipt verification failed for {model_id}")

        t_dec0 = time.perf_counter()
        dec_mat = np.zeros((MAX_BATCH_LANES, self.out_dim), dtype=np.int64)
        if compact_rx:
            dec_ints = key.decrypt_compact_ternary_outputs(
                inputs_hex,
                self.readout_weights_b5,
                self.in_dim,
                self.out_dim,
                out_frames_hex,
            )
            for o_idx, val in enumerate(dec_ints):
                lanes = unpack_batch_lanes(val)
                for lane in range(MAX_BATCH_LANES):
                    dec_mat[lane, o_idx] = int(lanes[lane])
        else:
            for o_idx, out_hex in enumerate(out_frames_hex):
                lanes = unpack_batch_lanes(key.decrypt_int(out_hex))
                for lane in range(MAX_BATCH_LANES):
                    dec_mat[lane, o_idx] = int(lanes[lane])
        decrypt_ms = (time.perf_counter() - t_dec0) * 1000.0

        max_abs_err = int(np.max(np.abs(dec_mat[:n_active] - ref_mat[:n_active])))
        if max_abs_err != 0:
            raise RuntimeError(f"Decrypted output mismatch vs reference: max_abs_err={max_abs_err}")

        dec_3d = dec_mat.reshape(MAX_BATCH_LANES, K_LOOKAHEAD, VOCAB_SIZE)
        dec_preds = dec_3d.argmax(axis=-1)
        token_parity_ok = bool(np.array_equal(dec_preds[:n_active], ref_preds[:n_active]))
        if not token_parity_ok:
            raise RuntimeError("Token argmax parity mismatch vs reference")

        server_engine_us = int(resp["engine_us"])
        server_engine_ms = server_engine_us / 1000.0
        n_batch_tokens = MAX_BATCH_LANES * K_LOOKAHEAD
        enc_server_tok_s = n_batch_tokens / max(server_engine_us / 1_000_000.0, 1e-9)
        enc_e2e_tok_s = n_batch_tokens / max(client_rtt_ms / 1000.0, 1e-9)

        outputs: list[dict[str, Any]] = []
        for idx in range(n_active):
            pred_toks = [VOCAB[int(t)] for t in dec_preds[idx]]
            lane_err = int(np.max(np.abs(dec_mat[idx] - ref_mat[idx])))
            lane_parity = bool(np.array_equal(dec_preds[idx], ref_preds[idx]))
            formatted = self.format_decision(
                pred_toks,
                confidence=float(conf_arr[idx]),
                squelched=bool(sq_arr[idx]),
            )
            outputs.append({
                "lane": idx,
                "prompt": prompts[idx],
                "domain": domains[idx],
                "prefix_tokens": [VOCAB[t] for t in prefixes[idx]],
                "max_abs_err": lane_err,
                "parity_ok": lane_parity,
                **formatted,
            })

        result: dict[str, Any] = {
            "model_id": model_id,
            "param_count": self.param_count,
            "in_dim": self.in_dim,
            "out_dim": self.out_dim,
            "nnz_weights": self.nnz_weights,
            "weight_bytes": int(resp.get("weight_bytes", self.compressed_weight_bytes)),
            "fp16_bytes": self.fp16_weight_bytes,
            "cpu_ms": round(cpu_out["cpu_ms"], 3),
            "cpu_tok_per_sec": round(cpu_out["cpu_tok_per_sec"], 1),
            "encrypt_ms": round(encrypt_ms, 2),
            "client_rtt_ms": round(client_rtt_ms, 3),
            "decrypt_ms": round(decrypt_ms, 2),
            "server_engine_us": server_engine_us,
            "server_engine_ms": round(server_engine_ms, 3),
            "encrypted_server_tok_per_sec": round(enc_server_tok_s, 1),
            "encrypted_e2e_tok_per_sec": round(enc_e2e_tok_s, 1),
            "max_abs_err": max_abs_err,
            "token_parity_pct": 100.0 if token_parity_ok else 0.0,
            "receipt_verified": receipt_ok,
            "receipt_op": resp["receipt_op"],
            "outputs": outputs,
        }
        if include_raw_artifacts:
            result["raw_artifacts"] = {
                "response": resp,
                "digest": digest,
                "inputs_hex": inputs_hex,
                "feat_mat": feat_mat,
                "dec_mat": dec_mat,
                "ref_mat": ref_mat,
            }
        return result


__all__ = [
    "BlindLoopedModelServer",
    "K_LOOKAHEAD",
    "PREFIX_LEN",
    "TOK2ID",
    "VOCAB",
    "VOCAB_SIZE",
]
