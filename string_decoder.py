# modules/string_decoder.py
# Decrypts Luraph 15.2 obfuscated strings.
# Luraph 15.2 uses a rolling XOR with a 3–13 byte key,
# optionally followed by a byte-rotation pass.

from __future__ import annotations
from itertools import cycle
from dataclasses import dataclass


@dataclass
class DecodedStringPool:
    strings:    list[str]        # Recovered plaintext strings
    raw_bytes:  list[bytes]      # Raw bytes before UTF-8 coercion
    key_used:   bytes            # XOR key that produced clean output
    rot_amount: int              # Rotation amount (0 = no rotation pass)


# ─────────────────────────────────────────────────────────────
#  XOR DECRYPTION
# ─────────────────────────────────────────────────────────────

def xor_decrypt(data: bytes, key: bytes) -> bytes:
    """Rolling XOR — key cycles over the full data length."""
    if not key or key == b'\x00':
        return data
    return bytes(b ^ k for b, k in zip(data, cycle(key)))


# ─────────────────────────────────────────────────────────────
#  BYTE ROTATION
#  Luraph 15.2 sometimes applies a ROL/ROR pass on top of XOR.
#  The rotation amount is stored as the first byte of the
#  decoded blob before string parsing begins.
# ─────────────────────────────────────────────────────────────

def rotate_byte_left(b: int, n: int) -> int:
    n &= 7
    return ((b << n) | (b >> (8 - n))) & 0xFF


def rotate_byte_right(b: int, n: int) -> int:
    n &= 7
    return ((b >> n) | (b << (8 - n))) & 0xFF


def apply_rotation(data: bytes, amount: int, direction: str = "right") -> bytes:
    if amount == 0:
        return data
    fn = rotate_byte_right if direction == "right" else rotate_byte_left
    return bytes(fn(b, amount) for b in data)


# ─────────────────────────────────────────────────────────────
#  STRING POOL PARSER
#  After XOR + rotation, the string section is a length-prefixed
#  array: [count: u32][len0: u16][str0 bytes][len1: u16]...
# ─────────────────────────────────────────────────────────────

class StringPoolParser:

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos  = 0

    def _read_uint8(self) -> int:
        v = self._data[self._pos]; self._pos += 1; return v

    def _read_uint16(self) -> int:
        v = int.from_bytes(self._data[self._pos:self._pos+2], "little")
        self._pos += 2; return v

    def _read_uint32(self) -> int:
        v = int.from_bytes(self._data[self._pos:self._pos+4], "little")
        self._pos += 4; return v

    def _read_bytes(self, n: int) -> bytes:
        v = self._data[self._pos:self._pos+n]; self._pos += n; return v

    def parse(self) -> tuple[list[bytes], int]:
        """
        Returns (string_bytes_list, bytes_consumed).
        Tries u32 count first, falls back to u16 if the parse fails.
        """
        saved = self._pos
        try:
            return self._parse_with_count_width(4), self._pos
        except Exception:
            self._pos = saved
            return self._parse_with_count_width(2), self._pos

    def _parse_with_count_width(self, width: int) -> list[bytes]:
        read_count = self._read_uint32 if width == 4 else self._read_uint16
        count = read_count()

        if count > 65535:
            raise ValueError(f"Implausible string count: {count}")

        result: list[bytes] = []
        for _ in range(count):
            length = self._read_uint16()
            result.append(self._read_bytes(length))

        return result


# ─────────────────────────────────────────────────────────────
#  MAIN DECODER
# ─────────────────────────────────────────────────────────────

class StringDecoder:
    """
    Accepts the raw decoded blob and XOR key.
    Attempts XOR + optional rotation, parses the string pool,
    returns DecodedStringPool.
    """

    def __init__(self, blob: bytes, xor_key: bytes) -> None:
        self.blob    = blob
        self.xor_key = xor_key

    def decode(self) -> DecodedStringPool:
        # Step 1: XOR pass
        after_xor = xor_decrypt(self.blob, self.xor_key)

        # Step 2: Detect rotation — first byte is the rot amount in 15.2
        rot_amount = after_xor[0] if after_xor else 0
        if rot_amount > 7:
            rot_amount = 0  # Implausible — no rotation pass in this blob

        after_rot = apply_rotation(after_xor[1:], rot_amount) if rot_amount else after_xor

        # Step 3: Parse string pool
        parser = StringPoolParser(after_rot)
        raw_strings, _ = parser.parse()

        # Step 4: Coerce bytes → str where valid UTF-8
        decoded_strings: list[str] = []
        for rb in raw_strings:
            try:
                decoded_strings.append(rb.decode("utf-8"))
            except UnicodeDecodeError:
                decoded_strings.append(rb.decode("latin-1"))  # Fallback

        return DecodedStringPool(
            strings    = decoded_strings,
            raw_bytes  = raw_strings,
            key_used   = self.xor_key,
            rot_amount = rot_amount,
        )

    # ── convenience: brute-force key if unknown ──────────────

    def brute_force_key(self, key_length: int = 3) -> bytes:
        """
        Attempts to recover the XOR key by assuming the first 4 bytes
        of the blob decrypt to a Luau bytecode header (\x1bLuau or \x1bLua).
        """
        targets = [b'\x1bLuau', b'\x1bLua\x51']

        for target in targets:
            candidate_key = bytearray()
            for i in range(min(key_length, len(target))):
                candidate_key.append(self.blob[i] ^ target[i])

            # Extend key to full length via cyclic pattern
            full_key = bytes(
                candidate_key[i % len(candidate_key)]
                for i in range(key_length)
            )
            test = xor_decrypt(self.blob[:8], full_key)
            if test[:4] in targets:
                return full_key

        return b'\x00'  # Could not recover — caller must handle
