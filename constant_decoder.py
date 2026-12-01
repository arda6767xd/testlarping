# modules/constant_decoder.py
# Post-processes parsed constants — resolves import chains,
# expands table constants, validates string references.

from __future__ import annotations
from dataclasses import dataclass
from typing import Any

from .bytecode_parser import LuauProto, LuauBytecodeChunk


@dataclass
class ResolvedConstant:
    index:    int
    raw:      Any
    resolved: str      # Human-readable form


# ─────────────────────────────────────────────────────────────
#  IMPORT CHAIN RESOLVER
#  Import constants in Luau bytecode are encoded as a packed
#  u32: [count(2)|id0(10)|id1(10)|id2(10)]
# ─────────────────────────────────────────────────────────────

def _resolve_import(packed: int, string_table: list[str]) -> str:
    count = (packed >> 30) & 0x3
    ids   = [
        (packed >> 20) & 0x3FF,
        (packed >> 10) & 0x3FF,
        (packed >>  0) & 0x3FF,
    ]
    parts = []
    for i in range(count):
        idx = ids[i]
        if 0 < idx <= len(string_table):
            parts.append(string_table[idx - 1])
        else:
            parts.append(f"<str_{idx}>")
    return ".".join(parts) if parts else f"<import:{packed:#010x}>"


# ─────────────────────────────────────────────────────────────
#  CONSTANT PRETTIFIER
# ─────────────────────────────────────────────────────────────

def _prettify(raw: Any, string_table: list[str]) -> str:
    if raw is None:
        return "nil"
    if isinstance(raw, bool):
        return "true" if raw else "false"
    if isinstance(raw, float):
        # Luau stores integers as floats — show cleanly
        if raw == int(raw) and abs(raw) < 1e15:
            return str(int(raw))
        return repr(raw)
    if isinstance(raw, str):
        return f'"{raw}"'
    if isinstance(raw, int):
        return str(raw)
    if isinstance(raw, tuple):
        tag, val = raw
        if tag == "import":
            return _resolve_import(val, string_table)
        if tag == "table":
            inner = ", ".join(f'"{s}"' for s in val)
            return f"{{{inner}}}"
        if tag == "closure":
            return f"<closure:{val}>"
        return f"<{tag}:{val}>"
    return repr(raw)


# ─────────────────────────────────────────────────────────────
#  CONSTANT DECODER
# ─────────────────────────────────────────────────────────────

class ConstantDecoder:

    def __init__(self, chunk: LuauBytecodeChunk) -> None:
        self._chunk = chunk

    def decode_proto(self, proto: LuauProto) -> list[ResolvedConstant]:
        st = self._chunk.string_table
        result: list[ResolvedConstant] = []
        for i, raw in enumerate(proto.constants):
            result.append(ResolvedConstant(
                index    = i,
                raw      = raw,
                resolved = _prettify(raw, st),
            ))
        return result

    def decode_all(self) -> dict[int, list[ResolvedConstant]]:
        """Returns {proto_index: [ResolvedConstant, ...]} for all protos."""
        out: dict[int, list[ResolvedConstant]] = {}
        for i, proto in enumerate(self._chunk.protos):
            out[i] = self.decode_proto(proto)
        return out
