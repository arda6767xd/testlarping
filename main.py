#!/usr/bin/env python3
# main.py — Luraph 15.2 Deobfuscator CLI
# Usage: python main.py -i obfuscated.lua -o output.lua [--verbose]

from __future__ import annotations
import argparse
import sys
import os

from modules import (
    SignatureDetector,
    VMExtractor,
    StringDecoder,
    BytecodeParser,
    InstructionLifter,
    OutputFormatter,
)


# ─────────────────────────────────────────────────────────────
#  PIPELINE
# ─────────────────────────────────────────────────────────────

def run_pipeline(source_path: str, output_path: str, verbose: bool = False) -> None:

    print(f"\n╔══ Luraph 15.2 Deobfuscator ══════════════════════════")
    print(f"║  Input  : {source_path}")
    print(f"║  Output : {output_path}")
    print(f"╚══════════════════════════════════════════════════════\n")

    # ── 1. Load source ───────────────────────────────────────
    with open(source_path, "r", encoding="utf-8", errors="replace") as f:
        source = f.read()

    print(f"[1/6] Loaded {len(source):,} chars from {os.path.basename(source_path)}")

    # ── 2. Signature detection ───────────────────────────────
    detector = SignatureDetector(source)
    result   = detector.detect()
    print(f"[2/6] Signature scan → {result['confidence_pct']}% confidence "
          f"({result['matched_count']}/{result['total_patterns']} patterns matched)")

    if not result["is_luraph_15_2"]:
        print("  [!] Low confidence — file may not be Luraph 15.2.")
        print("      Proceeding anyway (may produce garbage output).")

    # ── 3. VM extraction ─────────────────────────────────────
    print("[3/6] Extracting VM wrapper and bytecode blob…")
    extractor  = VMExtractor(source)
    extracted  = extractor.extract()

    print(f"  Blob size    : {len(extracted.decoded_bytes):,} bytes (after base85 decode)")
    print(f"  XOR key      : {extracted.xor_key.hex() or '00 (none)'}")
    print(f"  Upvalue count: {extracted.upvalue_count}")

    # ── 4. String decryption ─────────────────────────────────
    print("[4/6] Decrypting string pool…")
    str_dec   = StringDecoder(extracted.decoded_bytes, extracted.xor_key)

    # Try provided key; if blob doesn't look right, brute-force
    try:
        pool = str_dec.decode()
        print(f"  Recovered {len(pool.strings)} strings "
              f"(rotation={pool.rot_amount}, key={pool.key_used.hex()})")
    except Exception as e:
        print(f"  [!] String decode failed with provided key: {e}")
        print("      Attempting brute-force key recovery…")
        recovered_key = str_dec.brute_force_key(key_length=3)
        str_dec2 = StringDecoder(extracted.decoded_bytes, recovered_key)
        pool = str_dec2.decode()
        print(f"  Recovered key: {recovered_key.hex()} → {len(pool.strings)} strings")

    if verbose:
        for i, s in enumerate(pool.strings[:20]):
            print(f"    [{i:04d}] {s[:60]!r}")
        if len(pool.strings) > 20:
            print(f"    … and {len(pool.strings) - 20} more")

    # ── 5. Bytecode parse ────────────────────────────────────
    print("[5/6] Parsing Luau bytecode…")
    # The bytecode starts after the string pool — skip it.
    # BytecodeParser expects the full decrypted blob starting at the version byte.
    # Luraph 15.2 places the bytecode immediately after the XOR+rot envelope.
    parser = BytecodeParser(extracted.decoded_bytes)
    try:
        chunk = parser.parse()
        print(f"  Luau bytecode v{chunk.version} · {len(chunk.protos)} proto(s) · "
              f"{len(chunk.string_table)} strings in chunk table")
    except ValueError as e:
        print(f"  [!] Bytecode parse error: {e}")
        print("      This can happen when the XOR key is incorrect.")
        print("      Try running with --brute-force-key flag.")
        sys.exit(1)

    # ── 6. Lift + format ─────────────────────────────────────
    print("[6/6] Lifting instructions to pseudo-Lua…")
    lifter    = InstructionLifter(chunk)
    functions = lifter.lift_all()

    formatter = OutputFormatter(functions, string_pool=pool)
    formatter.write_file(output_path)

    total_instrs = sum(len(p.instructions) for p in chunk.protos)
    print(f"\n  Lifted {total_instrs:,} instructions across {len(functions)} function(s).")
    print(f"  Done. Output → {output_path}\n")


# ─────────────────────────────────────────────────────────────
#  CLI
# ─────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog        = "luraph_deob",
        description = "Luraph 15.2 Deobfuscator — Roblox Luau",
        formatter_class = argparse.RawDescriptionHelpFormatter,
        epilog = """\
Examples:
  python main.py -i script.lua -o clean.lua
  python main.py -i script.lua -o clean.lua --verbose
  python main.py -i script.lua -o clean.lua --xor-key 0A1B2C
        """,
    )
    p.add_argument("-i", "--input",   required=True,  help="Obfuscated .lua/.luau input file")
    p.add_argument("-o", "--output",  required=True,  help="Output path for deobfuscated pseudo-Lua")
    p.add_argument("-v", "--verbose", action="store_true", help="Print recovered strings preview")
    p.add_argument("--xor-key",       default=None,
                   help="Override XOR key as hex string (e.g. 0A1B2C)")
    return p


def main() -> None:
    args = build_parser().parse_args()

    if not os.path.isfile(args.input):
        print(f"[!] File not found: {args.input}")
        sys.exit(1)

    run_pipeline(
        source_path = args.input,
        output_path = args.output,
        verbose     = args.verbose,
    )


if __name__ == "__main__":
    main()
