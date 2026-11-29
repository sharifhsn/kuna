"""Print an annotated copy of an exported Kuna C file using its image's kuna seh --json inventory."""
import argparse
import json
from pathlib import Path
import re
import sys


HEX = rb"0x[0-9a-fA-F]+"
HEADER = re.compile(rb"^// Function: .* @ (" + HEX + rb")(?: \(rva " + HEX
                    + rb"\.\." + HEX + rb", size [0-9]+\))?\r?\n$")
# Consume literals and comments before considering code tokens.
TOKENS = re.compile(rb"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b__try\b|\{""", re.S)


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
    has_body = False
    for token in TOKENS.finditer(body):
        if token[0] == b"__try":
            break
        if token[0] == b"{":
            has_body = True
    else:
        if has_body:
            write_note(lines[0], body, handler, output)
    output.write(body)


def write_note(header, body, handler, output):
    ending = b"\r\n" if header.endswith(b"\r\n") else b"\n"
    note = f"// SEH handler RVA {handler:#x}; exception scopes unresolved in this export.".encode()
    if not body.startswith(note + ending):
        output.write(note + ending)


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
