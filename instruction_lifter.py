# modules/instruction_lifter.py
# Lifts Luau bytecode instructions into pseudo-Lua source.
# Output is not guaranteed to be 1:1 compilable but is
# semantically equivalent and human-readable.

from __future__ import annotations
from dataclasses import dataclass
from typing import Any

from .bytecode_parser import LuauProto, Instruction, LuauBytecodeChunk
from .constant_decoder import ConstantDecoder, ResolvedConstant


@dataclass
class LiftedFunction:
    name:       str
    proto_id:   int
    params:     list[str]
    body_lines: list[str]
    upvalues:   list[str]
    children:   list["LiftedFunction"]


# ─────────────────────────────────────────────────────────────
#  REGISTER NAMING
# ─────────────────────────────────────────────────────────────

def _reg(r: int, local_names: dict[int, str]) -> str:
    return local_names.get(r, f"r{r}")


def _kst(idx: int, constants: list[ResolvedConstant]) -> str:
    if 0 <= idx < len(constants):
        return constants[idx].resolved
    return f"k{idx}"


# ─────────────────────────────────────────────────────────────
#  SINGLE INSTRUCTION → PSEUDO-LUA
# ─────────────────────────────────────────────────────────────

def _lift_instruction(
    instr:      Instruction,
    proto:      LuauProto,
    constants:  list[ResolvedConstant],
    local_map:  dict[int, str],
    proto_id:   int,
) -> str:
    op  = instr.opname
    a, b, c, d = instr.a, instr.b, instr.c, instr.d

    def R(x: int) -> str: return _reg(x, local_map)
    def K(x: int) -> str: return _kst(x, constants)

    match op:
        case "NOP":          return "-- nop"
        case "BREAK":        return "-- break (debugger)"
        case "LOADNIL":      return f"{R(a)} = nil"
        case "LOADB":        return f"{R(a)} = {'true' if b else 'false'}" + (f"  -- skip +1" if c else "")
        case "LOADN":        return f"{R(a)} = {d}"
        case "LOADK":        return f"{R(a)} = {K(d)}"
        case "MOVE":         return f"{R(a)} = {R(b)}"
        case "GETUPVAL":     uname = proto.upvalue_names[b] if b < len(proto.upvalue_names) else f"up{b}"; return f"{R(a)} = {uname}"
        case "SETUPVAL":     uname = proto.upvalue_names[b] if b < len(proto.upvalue_names) else f"up{b}"; return f"{uname} = {R(a)}"
        case "GETIMPORT":    return f"{R(a)} = {K(d)}  -- import"
        case "GETTABLE":     return f"{R(a)} = {R(b)}[{R(c)}]"
        case "SETTABLE":     return f"{R(b)}[{R(c)}] = {R(a)}"
        case "GETTABLEKS":   return f"{R(a)} = {R(b)}.{K(c)}"
        case "SETTABLEKS":   return f"{R(b)}.{K(c)} = {R(a)}"
        case "GETTABLEN":    return f"{R(a)} = {R(b)}[{c}]"
        case "SETTABLEN":    return f"{R(b)}[{c}] = {R(a)}"
        case "NEWCLOSURE":   return f"{R(a)} = function()  -- proto[{d}]"
        case "NAMECALL":     return f"{R(a)}, ... = {R(b)}:{K(c)}(...)"
        case "CALL":
            args_end = a + b - 1
            rets_end = a + c - 2
            args = ", ".join(R(i) for i in range(a + 1, args_end + 1)) if b > 1 else "..."
            rets = ", ".join(R(i) for i in range(a, rets_end + 1)) if c > 1 else "..."
            if c == 1:
                return f"{R(a)}({args})"
            return f"{rets} = {R(a)}({args})"
        case "RETURN":
            if b == 0: return "return ..."
            if b == 1: return "return"
            vals = ", ".join(R(i) for i in range(a, a + b - 1))
            return f"return {vals}"
        case "JUMP":         return f"goto pc+{d}"
        case "JUMPBACK":     return f"goto pc{d}"
        case "JUMPIF":       return f"if {R(a)} then goto pc+{d}"
        case "JUMPIFNOT":    return f"if not {R(a)} then goto pc+{d}"
        case "JUMPIFEQ":     return f"if {R(a)} == {R(b)} then goto pc+{d}"
        case "JUMPIFLE":     return f"if {R(a)} <= {R(b)} then goto pc+{d}"
        case "JUMPIFLT":     return f"if {R(a)} < {R(b)} then goto pc+{d}"
        case "JUMPIFNOTEQ":  return f"if {R(a)} ~= {R(b)} then goto pc+{d}"
        case "JUMPIFNOTLE":  return f"if {R(a)} > {R(b)} then goto pc+{d}"
        case "JUMPIFNOTLT":  return f"if {R(a)} >= {R(b)} then goto pc+{d}"
        case "ADD":          return f"{R(a)} = {R(b)} + {R(c)}"
        case "SUB":          return f"{R(a)} = {R(b)} - {R(c)}"
        case "MUL":          return f"{R(a)} = {R(b)} * {R(c)}"
        case "DIV":          return f"{R(a)} = {R(b)} / {R(c)}"
        case "MOD":          return f"{R(a)} = {R(b)} % {R(c)}"
        case "POW":          return f"{R(a)} = {R(b)} ^ {R(c)}"
        case "ADDK":         return f"{R(a)} = {R(b)} + {K(c)}"
        case "SUBK":         return f"{R(a)} = {R(b)} - {K(c)}"
        case "MULK":         return f"{R(a)} = {R(b)} * {K(c)}"
        case "DIVK":         return f"{R(a)} = {R(b)} / {K(c)}"
        case "MODK":         return f"{R(a)} = {R(b)} % {K(c)}"
        case "POWK":         return f"{R(a)} = {R(b)} ^ {K(c)}"
        case "AND":          return f"{R(a)} = {R(b)} and {R(c)}"
        case "OR":           return f"{R(a)} = {R(b)} or {R(c)}"
        case "ANDK":         return f"{R(a)} = {R(b)} and {K(c)}"
        case "ORK":          return f"{R(a)} = {R(b)} or {K(c)}"
        case "CONCAT":       parts = " .. ".join(R(i) for i in range(b, c + 1)); return f"{R(a)} = {parts}"
        case "NOT":          return f"{R(a)} = not {R(b)}"
        case "MINUS":        return f"{R(a)} = -{R(b)}"
        case "LENGTH":       return f"{R(a)} = #{R(b)}"
        case "NEWTABLE":     return f"{R(a)} = {{}}  -- size hint: {b},{c}"
        case "DUPTABLE":     return f"{R(a)} = {K(d)}  -- dup table template"
        case "SETLIST":      return f"-- setlist {R(a)}[{c}..] = r{a+1}..r{a+b}"
        case "FORNPREP":     return f"-- fornprep: {R(a)} (limit={R(a+1)}, step={R(a+2)})"
        case "FORNLOOP":     return f"-- fornloop: {R(a)} → pc+{d}"
        case "FORGLOOP":     return f"-- forgloop: {R(a)} → pc+{d}"
        case "GETVARARGS":   return f"{R(a)}... = vararg  -- count={b}"
        case "FASTCALL":     return f"-- fastcall builtin[{a}]"
        case "FASTCALL1":    return f"-- fastcall1 builtin[{a}]({R(b)})"
        case "FASTCALL2":    return f"-- fastcall2 builtin[{a}]({R(b)}, {R(c)})"
        case "COVERAGE":     return "-- coverage probe"
        case "CAPTURE":      return f"-- capture upval mode={a} reg={b}"
        case "PREPVARARGS":  return f"-- prepvarargs: {a} fixed params"
        case "CLOSEUPVALS":  return f"-- closeupvals from r{a}"
        case _:              return f"-- {op} A={a} B={b} C={c} D={d}"


# ─────────────────────────────────────────────────────────────
#  PROTO → LIFTED FUNCTION
# ─────────────────────────────────────────────────────────────

class InstructionLifter:

    def __init__(self, chunk: LuauBytecodeChunk) -> None:
        self._chunk    = chunk
        self._dec      = ConstantDecoder(chunk)
        self._all_consts = self._dec.decode_all()

    def lift_proto(self, proto: LuauProto, proto_id: int) -> LiftedFunction:
        # Build local variable map {register: name}
        local_map: dict[int, str] = {}
        for i, (name, start, end) in enumerate(proto.local_vars):
            if name:
                local_map[i] = name

        constants = self._all_consts.get(proto_id, [])

        # Param names
        params = [local_map.get(i, f"a{i}") for i in range(proto.num_params)]
        if proto.is_vararg:
            params.append("...")

        # Lift each instruction
        body_lines: list[str] = []
        for instr in proto.instructions:
            line = _lift_instruction(instr, proto, constants, local_map, proto_id)
            body_lines.append(f"  [{instr.offset:04d}] {line}")

        # Recurse into nested protos
        children = [self.lift_proto(p, i) for i, p in enumerate(proto.protos)]

        name = proto.debug_name or f"proto_{proto_id}"

        return LiftedFunction(
            name       = name,
            proto_id   = proto_id,
            params     = params,
            body_lines = body_lines,
            upvalues   = proto.upvalue_names,
            children   = children,
        )

    def lift_all(self) -> list[LiftedFunction]:
        return [
            self.lift_proto(p, i)
            for i, p in enumerate(self._chunk.protos)
        ]
