"""Innocuous code; the danger is in requirements.txt."""

import csv


def load(path: str) -> list[dict]:
    with open(path, newline="") as f:
        return list(csv.DictReader(f))
