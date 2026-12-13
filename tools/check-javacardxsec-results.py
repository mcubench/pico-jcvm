#!/usr/bin/env python3
"""Check the pinned Java Card 3.0.5 JavacardxSec campaign CSV."""

import argparse
import csv


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path")
    parser.add_argument("--physical", action="store_true",
                        help="require the upload and cleanup stages")
    args = parser.parse_args()
    with open(args.csv_path, newline="", encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream, delimiter=";"))

    calls = [row for row in rows if row.get("row_type") == "CALL"]
    stages = [(row.get("stage"), row.get("stage_result")) for row in rows
              if row.get("row_type") == "STAGE"]
    expected_stages = [("TEST", "OK")]
    if args.physical:
        expected_stages = [("UPLOAD", "OK"), *expected_stages, ("CLEANUP", "OK")]

    identities = {(row.get("class"), row.get("method"), row.get("argument"))
                  for row in calls}
    bad = [row for row in calls if row.get("stage") != "TEST" or row.get("status") != "OK"]
    wrong_scope = [row for row in rows if row.get("area") != "JavacardxSec"
                   or row.get("api_version") != "305"]
    if len(calls) != 84 or len(identities) != 84 or bad or wrong_scope or stages != expected_stages:
        parser.exit(1, f"JAVACARDXSEC:FAIL calls={len(calls)} unique={len(identities)} "
                    f"bad={len(bad)} wrong_scope={len(wrong_scope)} stages={stages}\n")

    print("JAVACARDXSEC:PASS calls=84 status=OK")


if __name__ == "__main__":
    main()
