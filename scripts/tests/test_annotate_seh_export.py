import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "annotate_seh_export.py"


class SehExportTest(unittest.TestCase):
    def test_only_flat_handler_body_gets_a_comment(self):
        with tempfile.TemporaryDirectory() as tmp:
            inventory = Path(tmp) / "rows.json"
            source = Path(tmp) / "out.c"
            rows = [dict(addr=addr, handler_rva="0x98") for addr in ("0x10", "0x20")]
            inventory.write_text(json.dumps(dict(entries=2, rows=rows)))
            body = (b'// Function: flat @ 0x10\r\nvoid flat(void) { puts("__try"); /* __try */ }\r\n'
                    b'// Function: structured @ 0x20\nvoid structured(void) { __try {} __finally {} }\n'
                    b'// Function: ordinary @ 0x30\nvoid ordinary(void) {}\n')
            source.write_bytes(body)
            command = [sys.executable, SCRIPT, inventory, source]
            expected = body.replace(b'void flat', b'// SEH handler RVA 0x98; exception scopes unresolved in this export.\r\nvoid flat', 1)
            self.assertEqual(subprocess.check_output(command), expected)
            self.assertEqual(source.read_bytes(), body)
            source.write_bytes(expected)
            self.assertEqual(subprocess.check_output(command), expected)
            rows[1].update(addr="0x10", handler_rva="0x99")
            inventory.write_text(json.dumps(dict(entries=2, rows=rows)))
            failure = subprocess.run(command, capture_output=True)
            self.assertNotEqual(failure.returncode, 0)
            self.assertIn(b"conflicting handlers", failure.stderr)
            self.assertEqual(failure.stdout, b"")

    def test_database_query_rows_only_annotate_function_definitions(self):
        with tempfile.TemporaryDirectory() as tmp:
            inventory = Path(tmp) / "rows.json"
            source = Path(tmp) / "query.c"
            rows = [dict(addr=hex(addr), handler_rva="0x98") for addr in (16, 32, 48)]
            inventory.write_text(json.dumps(dict(entries=len(rows), rows=rows)))
            body = (b"// Function: f @ 0x10 (rva 0x0..0x10, size 16)\nvoid f(void) {}\n"
                    b"// Function: g @ 0x20 (rva 0x10..0x20, size 16)\nvoid g(void);\n"
                    b"// Function: h @ 0x30 (rva 0x20..0x30, size 16)\n// error: missing {\n")
            source.write_bytes(body)
            result = subprocess.check_output([sys.executable, SCRIPT, inventory, source])
            self.assertEqual(result, body.replace(b"void f", b"// SEH handler RVA 0x98; exception scopes unresolved in this export.\nvoid f"))
