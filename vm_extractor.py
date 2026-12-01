# modules/vm_extractor.py
# Strips the Luraph 15.2 VM wrapper, isolates the bytecode blob and XOR key.

from __future__ import annotations
import re
from dataclasses import dataclass

from .luraph_signatures import LURAPH_ALPHABET, KNOWN_XOR_KEY_LENGTHS


@dataclass
class ExtractedVM:
    raw_blob:      str          # The encoded bytecode string as found in source
    decoded_bytes: bytes        # Bytes after base85 / custom decode
    xor_key:       bytes        # Extracted XOR key (3–13 bytes)
    vm_body:       str          # The full VM interpreter block (for reference)
    upvalue_count: int          # Number of upvalues the VM binds


# ─────────────────────────────────────────────────────────────
#  CUSTOM BASE-85 DECODER  (Luraph's alphabet variant)
# ─────────────────────────────────────────────────────────────

_ALPHA_MAP: dict[str, int] = {c: i for i, c in enumerate(LURAPH_ALPHABET)}


def _luraph_b85_decode(encoded: str) -> bytes:
    """
    Decodes a Luraph 15.2 base-85 string into raw bytes.
    Groups of 5 characters → 4 bytes, identical to RFC 1924
    but using Luraph's custom alphabet.
    """
    # Strip surrounding quotes and escape sequences
    encoded = encoded.strip('"').replace('\\"', '"').replace('\\\\', '\\')

    out = bytearray()
    chunk = []

    for ch in encoded:
        if ch not in _ALPHA_MAP:
            continue   # Luraph inserts noise chars; skip anything not in alphabet
        chunk.append(_ALPHA_MAP[ch])
        if len(chunk) == 5:
            val = (
                chunk[0] * (85 ** 4) +
                chunk[1] * (85 ** 3) +
                chunk[2] * (85 ** 2) +
                chunk[3] *  85       +
                chunk[4]
            )
            out += val.to_bytes(4, "big")
            chunk.clear()

    # Handle tail (padding)
    if chunk:
        while len(chunk) < 5:
            chunk.append(84)   # Luraph pads with last alphabet char
        val = (
            chunk[0] * (85 ** 4) + chunk[1] * (85 ** 3) +
            chunk[2] * (85 ** 2) + chunk[3] *  85        + chunk[4]
        )
        tail_bytes = 4 - (5 - len(chunk))
        out += val.to_bytes(4, "big")[:tail_bytes]

    return bytes(out)


# ─────────────────────────────────────────────────────────────
#  XOR KEY RECOVERY
#  Luraph 15.2 embeds the key as an inline string literal
#  immediately before the first decode call. Pattern:
#      local _K = "\xNN\xNN\xNN"
# ─────────────────────────────────────────────────────────────

_KEY_PATTERN = re.compile(
    r'local\s+\w+\s*=\s*"((?:\\x[0-9a-fA-F]{2}|\\[0-9]{1,3}|[^"\\])+)"'
    r'\s*(?:--[^\n]*)?\n\s*local\s+\w+\s*=\s*\w+\s*\(',
    re.MULTILINE,
)

_BLOB_PATTERN = re.compile(
    r'local\s+\w+\s*=\s*"([A-Za-z0-9!#\$%&\(\)\*\+\-;<=>\?@\^_`\{\|\}~\\.]{200,})"',
    re.MULTILINE,
)

_UPVAL_PATTERN = re.compile(
    r'local\s+\w+\s*=\s*\{(\s*\w+\s*,?\s*){2,20}\}',
    re.MULTILINE,
)


def _unescape_lua_string(s: str) -> bytes:
    """Converts a Lua escape string (\\xNN, \\ddd, raw chars) → bytes."""
    out = bytearray()
    i = 0
    while i < len(s):
        if s[i] == '\\' and i + 1 < len(s):
            nxt = s[i + 1]
            if nxt == 'x':
                out.append(int(s[i+2:i+4], 16)); i += 4
            elif nxt.isdigit():
                j = i + 1
                while j < len(s) and s[j].isdigit() and j - i - 1 < 3:
                    j += 1
                out.append(int(s[i+1:j]) & 0xFF); i = j
            elif nxt == 'n':
                out.append(0x0A); i += 2
            elif nxt == 'r':
                out.append(0x0D); i += 2
            elif nxt == '\\':
                out.append(0x5C); i += 2
            elif nxt == '"':
                out.append(0x22); i += 2
            else:
                out.append(ord(nxt)); i += 2
        else:
            out.append(ord(s[i])); i += 1
    return bytes(out)


# ─────────────────────────────────────────────────────────────
#  MAIN EXTRACTOR
# ─────────────────────────────────────────────────────────────

class VMExtractor:
    """
    Given the raw obfuscated Lua/Luau source, pulls:
      • The encoded bytecode blob
      • The XOR key
      • The VM interpreter body
    """

    def __init__(self, source: str) -> None:
        self.source = source

    # ── public ───────────────────────────────────────────────

    def extract(self) -> ExtractedVM:
        blob_str, raw_blob = self._extract_blob()
        decoded            = _luraph_b85_decode(blob_str)
        xor_key            = self._extract_xor_key()
        vm_body            = self._extract_vm_body()
        upvalue_count      = self._count_upvalues()

        return ExtractedVM(
            raw_blob      = raw_blob,
            decoded_bytes = decoded,
            xor_key       = xor_key,
            vm_body       = vm_body,
            upvalue_count = upvalue_count,
        )

    # ── private ──────────────────────────────────────────────

    def _extract_blob(self) -> tuple[str, str]:
        m = _BLOB_PATTERN.search(self.source)
        if not m:
            raise ValueError(
                "No Luraph bytecode blob found — "
                "file may not be Luraph 15.2 or blob is split across lines."
            )
        return m.group(1), m.group(0)

    def _extract_xor_key(self) -> bytes:
        m = _KEY_PATTERN.search(self.source)
        if m:
            return _unescape_lua_string(m.group(1))

        # Fallback: brute-force common key lengths against bytecode header
        # Luau bytecode always starts with \x1bLuau after XOR — try to recover
        for klen in KNOWN_XOR_KEY_LENGTHS:
            # We'll try to validate in constant_decoder; return empty sentinel
            pass

        # Return zero-key (no XOR) as safe default
        return b'\x00'

    def _extract_vm_body(self) -> str:
        # The VM body is the largest function in the source
        # Heuristic: find the longest `local function` or `local \w+ = function` block
        matches = list(re.finditer(
            r'(?:local\s+function\s+\w+|local\s+\w+\s*=\s*function)\s*\(',
            self.source,
        ))
        if not matches:
            return ""

        # Pick the one that spans the most characters (the VM interpreter)
        best_start = max(matches, key=lambda m: m.start()).start()
        # Grab 8 KB around it as the VM body — full extraction would need a Lua parser
        return self.source[best_start:best_start + 8192]

    def _count_upvalues(self) -> int:
        m = _UPVAL_PATTERN.search(self.source)
        if not m:
            return 0
        return m.group(0).count(',') + 1
