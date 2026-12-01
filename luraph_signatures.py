# modules/luraph_signatures.py
# Luraph 15.2 signature database — pattern matching against obfuscated source

from __future__ import annotations
import re

# ─────────────────────────────────────────────────────────────
#  LURAPH 15.2 KNOWN SIGNATURES
#  These regex patterns match structural markers Luraph 15.2
#  injects into every output. Version identification is done
#  before any decode attempt.
# ─────────────────────────────────────────────────────────────

LURAPH_15_2_SIGNATURES: list[str] = [
    # VM bootstrap pattern — Luraph 15.2 always opens with a
    # local function wrapper assigned to an upvalue table
    r'local\s+\w+\s*=\s*\{[^\}]{0,80}\}\s*local\s+\w+\s*=\s*function',

    # Bytecode blob pattern — long base85 / custom-encoded string
    r'local\s+\w+\s*=\s*"[A-Za-z0-9+/=\\]{200,}"',

    # Opcode dispatcher — the heart of the Luraph VM
    r'while\s+true\s+do\s+local\s+\w+\s*=\s*\w+\[\w+\]',

    # Stack initializer signature
    r'local\s+\w+\s*=\s*\{\}\s*local\s+\w+\s*=\s*0\s*local\s+\w+\s*=\s*\{\}',

    # Constant pool extraction — 15.2 uses a 3-byte XOR key embedded inline
    r'local\s+\w+\s*=\s*\w+\(\w+,\s*\d+,\s*\d+\)',

    # Upvalue binding marker
    r'setfenv\s*\(\s*\w+\s*,\s*\w+\s*\)',
]

LURAPH_VERSION_HEADER = b'\x1bLua'   # Lua 5.1 header magic
LUAU_VERSION_HEADER   = b'\x1bLuau' # Luau extended header

# XOR key lengths Luraph 15.2 uses (cycles through these)
KNOWN_XOR_KEY_LENGTHS: list[int] = [3, 5, 7, 11, 13]

# Luraph 15.2 string encoding table (custom base85 variant)
LURAPH_ALPHABET = (
    "0123456789"
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "!#$%&()*+-;<=>?@^_`{|}~"
)

# ─────────────────────────────────────────────────────────────
#  LUAU OPCODE TABLE  (v3 bytecode, Roblox 2023+)
# ─────────────────────────────────────────────────────────────
LUAU_OPCODES: dict[int, str] = {
    0:  "NOP",         1:  "BREAK",       2:  "LOADNIL",
    3:  "LOADB",       4:  "LOADN",       5:  "LOADK",
    6:  "MOVE",        7:  "GETUPVAL",    8:  "SETUPVAL",
    9:  "CLOSEUPVALS", 10: "GETIMPORT",   11: "GETTABLE",
    12: "SETTABLE",    13: "GETTABLEKS",  14: "SETTABLEKS",
    15: "GETTABLEN",   16: "SETTABLEN",   17: "NEWCLOSURE",
    18: "NAMECALL",    19: "CALL",        20: "RETURN",
    21: "JUMP",        22: "JUMPBACK",    23: "JUMPIF",
    24: "JUMPIFNOT",   25: "JUMPIFEQ",    26: "JUMPIFLE",
    27: "JUMPIFLT",    28: "JUMPIFNOTEQ", 29: "JUMPIFNOTLE",
    30: "JUMPIFNOTLT", 31: "ADD",         32: "SUB",
    33: "MUL",         34: "DIV",         35: "MOD",
    36: "POW",         37: "ADDK",        38: "SUBK",
    39: "MULK",        40: "DIVK",        41: "MODK",
    42: "POWK",        43: "AND",         44: "OR",
    45: "ANDK",        46: "ORK",         47: "CONCAT",
    48: "NOT",         49: "MINUS",       50: "LENGTH",
    51: "NEWTABLE",    52: "DUPTABLE",    53: "SETLIST",
    54: "FORNPREP",    55: "FORNLOOP",    56: "FORGLOOP",
    57: "FORGPREP_INEXT", 58: "FORGLOOP_INEXT",
    59: "FORGPREP_NEXT",  60: "FORGLOOP_NEXT",
    61: "GETVARARGS",  62: "DUPCLOSURE",  63: "PREPVARARGS",
    64: "LOADKX",      65: "JUMPX",       66: "FASTCALL",
    67: "COVERAGE",    68: "CAPTURE",     69: "FASTCALL1",
    70: "FASTCALL2",   71: "FASTCALL2K",  72: "FORGPREP",
    73: "JUMPXEQKNIL", 74: "JUMPXEQKB",   75: "JUMPXEQKN",
    76: "JUMPXEQKS",
}

# ─────────────────────────────────────────────────────────────
#  SIGNATURE DETECTOR
# ─────────────────────────────────────────────────────────────

class SignatureDetector:
    """
    Runs all known Luraph 15.2 patterns against source text.
    Returns a confidence score and matched patterns.
    """

    def __init__(self, source: str) -> None:
        self.source  = source
        self.matches: list[str] = []
        self.score   = 0

    def detect(self) -> dict[str, object]:
        for pattern in LURAPH_15_2_SIGNATURES:
            if re.search(pattern, self.source, re.MULTILINE | re.DOTALL):
                self.matches.append(pattern[:40] + "…")
                self.score += 1

        confidence = round((self.score / len(LURAPH_15_2_SIGNATURES)) * 100, 1)

        return {
            "is_luraph_15_2": self.score >= 3,
            "confidence_pct": confidence,
            "matched_count":  self.score,
            "total_patterns": len(LURAPH_15_2_SIGNATURES),
        }
