# modules/bytecode_parser.py
# Parses Luau v3 bytecode format into structured function protos.
# Reference: Roblox open-source Luau compiler output spec.

from __future__ import annotations
import struct
from dataclasses import dataclass, field
from typing import Any

from .luraph_signatures import LUAU_OPCODES


# ─────────────────────────────────────────────────────────────
#  DATA STRUCTURES
# ─────────────────────────────────────────────────────────────

@dataclass
class Instruction:
    offset:  int
    opcode:  int
    opname:  str
    a:       int      # Register A
    b:       int      # Register B  / aux field
    c:       int      # Register C
    d:       int      # signed D field (for jump targets)
    raw:     int      # Raw 32-bit word


@dataclass
class LuauProto:
    """A single Luau function prototype (closure template)."""
    max_stack_size:  int
    num_params:      int
    num_upvalues:    int
    is_vararg:       bool
    flags:           int

    instructions:    list[Instruction]        = field(default_factory=list)
    constants:       list[Any]                = field(default_factory=list)
    protos:          list["LuauProto"]        = field(default_factory=list)
    upvalue_names:   list[str]               = field(default_factory=list)
    local_vars:      list[tuple[str,int,int]] = field(default_factory=list)
    debug_name:      str                     = ""
    line_info:       list[int]               = field(default_factory=list)


@dataclass
class LuauBytecodeChunk:
    version:       int
    type_version:  int
    string_table:  list[str]
    protos:        list[LuauProto]
    main_proto_id: int


# ─────────────────────────────────────────────────────────────
#  READER  (little-endian stream)
# ─────────────────────────────────────────────────────────────

class BytecodeReader:

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos  = 0

    @property
    def pos(self) -> int:
        return self._pos

    def remaining(self) -> int:
        return len(self._data) - self._pos

    def read_byte(self) -> int:
        v = self._data[self._pos]; self._pos += 1; return v

    def read_uint16(self) -> int:
        v = int.from_bytes(self._data[self._pos:self._pos+2], "little")
        self._pos += 2; return v

    def read_uint32(self) -> int:
        v = int.from_bytes(self._data[self._pos:self._pos+4], "little")
        self._pos += 4; return v

    def read_int32(self) -> int:
        v = struct.unpack_from("<i", self._data, self._pos)[0]
        self._pos += 4; return v

    def read_double(self) -> float:
        v = struct.unpack_from("<d", self._data, self._pos)[0]
        self._pos += 8; return v

    def read_varint(self) -> int:
        """LEB128 unsigned varint."""
        result, shift = 0, 0
        while True:
            b = self.read_byte()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        return result

    def read_string_ref(self, string_table: list[str]) -> str:
        idx = self.read_varint()
        return string_table[idx - 1] if idx > 0 else ""


# ─────────────────────────────────────────────────────────────
#  INSTRUCTION DECODER
# ─────────────────────────────────────────────────────────────

def _decode_instruction(word: int, offset: int) -> Instruction:
    opcode = word & 0xFF
    a      = (word >>  8) & 0xFF
    b      = (word >> 16) & 0xFF
    c      = (word >> 24) & 0xFF
    # D is the signed 16-bit field spanning B+C
    d      = struct.unpack("<h", struct.pack("<H", (word >> 16) & 0xFFFF))[0]

    return Instruction(
        offset = offset,
        opcode = opcode,
        opname = LUAU_OPCODES.get(opcode, f"UNK_{opcode:02X}"),
        a = a, b = b, c = c, d = d,
        raw = word,
    )


# ─────────────────────────────────────────────────────────────
#  PROTO PARSER
# ─────────────────────────────────────────────────────────────

class ProtoParser:

    def __init__(self, reader: BytecodeReader, string_table: list[str]) -> None:
        self._r  = reader
        self._st = string_table

    def parse(self) -> LuauProto:
        r = self._r

        max_stack   = r.read_byte()
        num_params  = r.read_byte()
        num_upvals  = r.read_byte()
        is_vararg   = bool(r.read_byte())
        flags       = r.read_byte()

        # Type info (Luau typed functions — skip over it)
        type_size = r.read_varint()
        r._pos   += type_size   # Skip raw type encoding bytes

        # Instructions
        instr_count  = r.read_varint()
        instructions = []
        for i in range(instr_count):
            word = r.read_uint32()
            instructions.append(_decode_instruction(word, i))

        # Constants
        const_count = r.read_varint()
        constants: list[Any] = []
        for _ in range(const_count):
            tag = r.read_byte()
            if   tag == 0:   constants.append(None)
            elif tag == 1:   constants.append(bool(r.read_byte()))
            elif tag == 2:   constants.append(r.read_double())
            elif tag == 3:   constants.append(r.read_string_ref(self._st))
            elif tag == 4:   constants.append(("import", r.read_uint32()))
            elif tag == 5:
                n = r.read_uint32()
                constants.append(("table", [r.read_string_ref(self._st) for _ in range(n)]))
            elif tag == 6:   constants.append(("closure", r.read_varint()))
            elif tag == 7:   constants.append(r.read_varint())   # vector — read as int approx
            else:            constants.append(("unknown_const", tag))

        # Nested protos
        proto_count = r.read_varint()
        protos: list[LuauProto] = []
        for _ in range(proto_count):
            protos.append(ProtoParser(r, self._st).parse())

        # Debug info
        debug_name  = r.read_string_ref(self._st)
        line_info:  list[int] = []
        local_vars: list[tuple[str, int, int]] = []
        upval_names: list[str] = []

        has_lines = r.read_byte()
        if has_lines:
            line_gap_log2 = r.read_byte()
            line_gap      = 1 << line_gap_log2
            line_count    = (instr_count + line_gap - 1) >> line_gap_log2
            for _ in range(instr_count):
                line_info.append(r.read_byte())   # Delta-encoded line increments
            for _ in range(line_count):
                r.read_int32()   # Baseline line numbers — consume

        has_debug = r.read_byte()
        if has_debug:
            local_count = r.read_varint()
            for _ in range(local_count):
                name     = r.read_string_ref(self._st)
                start_pc = r.read_varint()
                end_pc   = r.read_varint()
                reg      = r.read_byte()
                local_vars.append((name, start_pc, end_pc))

            upval_count = r.read_varint()
            for _ in range(upval_count):
                upval_names.append(r.read_string_ref(self._st))

        return LuauProto(
            max_stack_size = max_stack,
            num_params     = num_params,
            num_upvalues   = num_upvals,
            is_vararg      = is_vararg,
            flags          = flags,
            instructions   = instructions,
            constants      = constants,
            protos         = protos,
            upvalue_names  = upval_names,
            local_vars     = local_vars,
            debug_name     = debug_name,
            line_info      = line_info,
        )


# ─────────────────────────────────────────────────────────────
#  CHUNK PARSER  (top-level entry)
# ─────────────────────────────────────────────────────────────

class BytecodeParser:
    """
    Entry point. Feed it the decrypted bytecode bytes,
    get back a LuauBytecodeChunk.
    """

    LUAU_MAGIC = b'\x1bLuau'
    MIN_VERSION = 3
    MAX_VERSION = 6

    def __init__(self, data: bytes) -> None:
        self._data = data

    def parse(self) -> LuauBytecodeChunk:
        r = BytecodeReader(self._data)

        # Version byte (Luau doesn't use the \x1bLuau magic in raw bytecode,
        # only in .luau source files; raw bytecode starts with version byte)
        version = r.read_byte()

        if version == 0:
            # Error chunk — Luraph sometimes wraps error messages
            error_msg_len = r.read_varint()
            msg = r._data[r.pos:r.pos + error_msg_len].decode("utf-8", errors="replace")
            raise ValueError(f"Bytecode is an error chunk: {msg}")

        if not (self.MIN_VERSION <= version <= self.MAX_VERSION):
            raise ValueError(
                f"Unsupported Luau bytecode version {version}. "
                f"Expected {self.MIN_VERSION}–{self.MAX_VERSION}."
            )

        type_version = r.read_byte()

        # String table
        string_count  = r.read_varint()
        string_table: list[str] = []
        for _ in range(string_count):
            length = r.read_varint()
            raw    = r._data[r.pos:r.pos + length]
            r._pos += length
            string_table.append(raw.decode("utf-8", errors="replace"))

        # Function protos
        proto_count = r.read_varint()
        protos: list[LuauProto] = []
        for _ in range(proto_count):
            protos.append(ProtoParser(r, string_table).parse())

        main_proto_id = r.read_varint()

        return LuauBytecodeChunk(
            version       = version,
            type_version  = type_version,
            string_table  = string_table,
            protos        = protos,
            main_proto_id = main_proto_id,
        )
