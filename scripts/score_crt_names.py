"""Score one held-out build's labeled public function starts from a CSV file."""

import argparse
import csv
import json
from pathlib import Path


def score(source):
    reader = csv.DictReader(source)
    columns = {"symbol", "rva", "size", "expected_library", "predicted_name_or_null", "negative"}
    if not columns.issubset(reader.fieldnames or ()):
        raise ValueError("missing columns: " + ", ".join(sorted(columns - set(reader.fieldnames or ()))))
    starts = {}
    for row in reader:
        if None in row or any(row[k] is None for k in columns):
            raise ValueError(f"line {reader.line_num}: malformed row")
        address = int(row["rva"], 0)
        size = int(row["size"], 0)
        symbol = row["symbol"].strip()
        library = row["expected_library"].strip()
        negative = row["negative"].strip().lower()
        prediction = row["predicted_name_or_null"].strip()
        if prediction == "null":
            prediction = ""
        if negative not in {"true", "false"} or not symbol or address < 0 or size < 0:
            raise ValueError(f"line {reader.line_num}: invalid label or extent")
        if negative == "false" and not library:
            raise ValueError(f"line {reader.line_num}: library label required")
        labels, prior = starts.setdefault(address, (set(), prediction))
        if prior != prediction:
            raise ValueError(f"line {reader.line_num}: conflicting predictions for one RVA")
        labels.add((symbol, library, negative == "true"))
    correct = missed = wrong = negatives = false_names = ambiguous = tie_calls = positives = 0
    predictions = 0
    startup_starts = 0
    unresolved_startup = []
    for address, (labels, prediction) in starts.items():
        predictions += bool(prediction)
        negative_only = all(label[2] for label in labels)
        if negative_only:
            negatives += 1
            false_names += bool(prediction)
        startup_names = sorted({name for name, _, negative in labels
                                if not negative and name.startswith("__scrt_")})
        if startup_names:
            startup_starts += 1
            if len(labels) > 1 or prediction != startup_names[0]:
                unresolved_startup.append(dict(rva=address, names=startup_names,
                                               ambiguous=len(labels) > 1, prediction=prediction or None))
        if len(labels) > 1:
            ambiguous += 1
            tie_calls += bool(prediction)
            continue
        if negative_only:
            continue
        name, _, _ = next(iter(labels))
        positives += 1
        if prediction == name:
            correct += 1
        elif prediction:
            wrong += 1
        else:
            missed += 1
    return dict(startup_starts=startup_starts,
                unresolved_startup=sorted(unresolved_startup, key=lambda row: row["rva"]),
                starts=len(starts), library_starts=positives, negative_starts=negatives,
                ambiguous_starts=ambiguous, predictions_on_ties=tie_calls, correct_names=correct,
                wrong_library_names=wrong, unnamed_library_starts=missed, named_negatives=false_names,
                name_precision=correct / predictions if predictions else None,
                negative_false_positive_rate=false_names / negatives if negatives else None,
                library_name_miss_rate=(wrong + missed) / positives if positives else None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    args = parser.parse_args()
    try:
        with args.csv.open(encoding="utf-8-sig", newline="") as source:
            print(json.dumps(score(source), sort_keys=True))
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(1, f"score_crt_names: {exc}\n")
