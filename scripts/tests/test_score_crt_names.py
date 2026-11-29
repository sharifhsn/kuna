import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "score_crt_names.py"
HEADER = "symbol,rva,size,expected_library,predicted_name_or_null,negative\n"


class CrtNameScoreTest(unittest.TestCase):
    def run_score(self, rows):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "labels.csv"
            path.write_text(HEADER + rows, encoding="utf-8")
            return subprocess.run([sys.executable, SCRIPT, path], capture_output=True, text=True,
                                  timeout=15)

    def test_scores_starts_once_and_requires_abstention_on_ties(self):
        rows = ("one,16,4,crt,one,false\none,0x10,4,crt,one,false\n"
                "two,20,4,crt,wrong,false\nthree,24,4,crt,null,false\n"
                "ours,28,4,,wrong,true\nother,32,4,,,true\n"
                "folded,36,4,crt,folded,false\nalias,36,4,,folded,true\n")
        result = self.run_score(rows)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["starts"], 6)
        self.assertEqual(data["predictions_on_ties"], 1)
        self.assertEqual(data["name_precision"], 1 / 4)
        self.assertEqual(data["negative_false_positive_rate"], 1 / 2)
        self.assertEqual(data["library_name_miss_rate"], 2 / 3)

    def test_all_negative_aliases_count_as_one_known_negative(self):
        result = self.run_score("a,16,4,,spurious,true\nb,16,4,,spurious,true\n"
                                "lib,20,4,crt,lib,false\nuser,24,4,,,true\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["negative_starts"], 2)
        self.assertEqual(data["named_negatives"], 1)
        self.assertEqual(data["predictions_on_ties"], 1)
        self.assertEqual(data["negative_false_positive_rate"], 0.5)
        self.assertEqual(data["name_precision"], 0.5)

    def test_abstention_and_unknown_denominators(self):
        result = self.run_score("ours,16,4,,,true\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertIsNone(data["library_name_miss_rate"])
        self.assertIsNone(data["name_precision"])
        self.assertEqual(data["negative_false_positive_rate"], 0)

    def test_startup_coverage_reports_absent_and_ambiguous_names(self):
        rows = ("__scrt_ok,16,4,crt,__scrt_ok,false\n"
                "__scrt_tie,24,4,crt,__scrt_tie,false\nother,24,4,,__scrt_tie,true\n"
                "__scrt_missing,20,4,crt,,false\n__scrt_user,28,4,,,true\n")
        result = self.run_score(rows)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["startup_starts"], 3)
        self.assertEqual(data["unresolved_startup"], [
            dict(rva=20, names=["__scrt_missing"], ambiguous=False, prediction=None),
            dict(rva=24, names=["__scrt_tie"], ambiguous=True, prediction="__scrt_tie"),
        ])

    def test_rejects_conflicting_predictions(self):
        result = self.run_score("a,16,4,crt,a,false\nb,16,4,crt,b,false\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting predictions", result.stderr)
        self.assertEqual(result.stdout, "")
