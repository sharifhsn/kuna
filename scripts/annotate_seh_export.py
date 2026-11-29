"""Print an annotated copy of an exported Kuna C file using its image's kuna seh --json inventory."""
import argparse
import json
from pathlib import Path
import re
import sys


HEADER = re.compile(rb"^// Function: .* @ (0x[0-9a-fA-F]+)\r?\n$")
# Consume literals and comments before considering code tokens.
TOKENS = re.compile(rb"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b__try\b""", re.S)


def address(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", value):
        raise ValueError("expected a hexadecimal inventory address")
    return int(value, 16)


def handlers(inventory):
    rows = inventory["rows"]
    if not isinstance(rows, list) or inventory["entries"] != len(rows):
        raise ValueError("inventory row count mismatch")
    result = {}
    for row in rows:
        start = address(row["addr"])
        handler = address(row["handler_rva"])
        if start in result and result[start] != handler:
            raise ValueError(f"conflicting handlers at {start:#x}")
        result[start] = handler
    return result


def write_block(lines, handler, output):
    output.write(lines[0])
    body = b"".join(lines[1:])
    if handler is not None and body.strip() and not any(m[0] == b"__try" for m in TOKENS.finditer(body)):
        ending = b"\r\n" if lines[0].endswith(b"\r\n") else b"\n"
        note = f"// SEH handler RVA {handler:#x}; exception scopes unresolved in this export.".encode()
        if not body.startswith(note + ending):
            output.write(note + ending)
    output.write(body)


def annotate(source, inventory, output):
    block = []
    handler = None
    for line in source:
        header = HEADER.match(line)
        if line.startswith(b"// Function: "):
            if block:
                write_block(block, handler, output)
            handler = inventory.get(int(header[1], 16)) if header else None
            block = []
        if handler is not None:
            block.append(line)
        else:
            output.write(line)
    if block:
        write_block(block, handler, output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("exported_c", type=Path)
    args = parser.parse_args()
    try:
        with args.inventory.open(encoding="utf-8") as src:
            inventory = handlers(json.load(src))
        with args.exported_c.open("rb") as source:
            annotate(source, inventory, sys.stdout.buffer)
    except (ValueError, TypeError, KeyError, OSError) as exc:
        parser.exit(1, f"annotate_seh_export: {exc}\n")
