# modules/output_formatter.py
# Formats LiftedFunction trees into clean pseudo-Lua output.

from __future__ import annotations
from io import StringIO
from .instruction_lifter import LiftedFunction
from .string_decoder import DecodedStringPool


BANNER = """\
-- ════════════════════════════════════════════════════════════
--  Luraph 15.2 Deobfuscator — Output
--  Generated pseudo-Lua (semantically equivalent, may need
--  manual cleanup for 1:1 compilation)
-- ════════════════════════════════════════════════════════════
"""


class OutputFormatter:

    def __init__(
        self,
        functions:   list[LiftedFunction],
        string_pool: DecodedStringPool | None = None,
    ) -> None:
        self._funcs  = functions
        self._pool   = string_pool
        self._buf    = StringIO()

    # ── public ───────────────────────────────────────────────

    def render(self) -> str:
        self._buf = StringIO()
        self._buf.write(BANNER)
        self._buf.write("\n")

        if self._pool:
            self._render_string_table()

        for fn in self._funcs:
            self._render_function(fn, depth=0)

        return self._buf.getvalue()

    # ── private ──────────────────────────────────────────────

    def _w(self, text: str) -> None:
        self._buf.write(text + "\n")

    def _render_string_table(self) -> None:
        self._w("-- ── String Pool ─────────────────────────────────────")
        for i, s in enumerate(self._pool.strings):
            preview = s[:80].replace('\n', '\\n')
            self._w(f"-- [{i:04d}] {preview!r}")
        self._w("")

    def _render_function(self, fn: LiftedFunction, depth: int) -> None:
        indent = "  " * depth
        params = ", ".join(fn.params)
        upvals = ", ".join(fn.upvalues) if fn.upvalues else "none"

        self._w(f"{indent}-- ── function: {fn.name}  (upvalues: {upvals})")
        self._w(f"{indent}local function {fn.name}({params})")

        for line in fn.body_lines:
            self._w(f"{indent}{line}")

        # Nested closures
        for child in fn.children:
            self._w(f"{indent}  -- [nested closure]")
            self._render_function(child, depth + 2)

        self._w(f"{indent}end  -- {fn.name}")
        self._w("")

    def write_file(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.render())
        print(f"[+] Wrote deobfuscated output → {path}")
