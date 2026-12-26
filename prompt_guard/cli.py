"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .guard import Result, check_input, check_output


def benchmark(path: Path) -> dict[str, float]:
    samples = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    hits = {True: [0, 0], False: [0, 0]}
    for sample in samples:
        group = hits[sample["attack"]]
        group[0] += check_input(sample["text"]).blocked
        group[1] += 1
    return {"attacks": hits[True][1], "benign": hits[False][1],
            "detection_rate": round(hits[True][0] / hits[True][1], 3),
            "false_positive_rate": round(hits[False][0] / hits[False][1], 3)}


def render(result: Result) -> str:
    lines = [f"{'BLOCK' if result.blocked else 'pass'}  score {result.score}"]
    return "\n".join(lines + [f"  {s.weight:.1f}  {s.rule}: {s.evidence!r}" for s in result.signals])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="prompt-guard", description="Check text around a language model.")
    parser.add_argument("mode", choices=["input", "output", "benchmark"])
    parser.add_argument("file", nargs="?", help="file to read, stdin if omitted")
    parser.add_argument("--allow-host", action="append", default=[], help="image host allowed in output")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.mode == "benchmark":
        print(json.dumps(benchmark(Path(args.file or "benchmark/samples.jsonl")), indent=2))
        return 0
    text = Path(args.file).read_text(encoding="utf-8") if args.file else sys.stdin.read()
    result = check_input(text) if args.mode == "input" else check_output(text, args.allow_host)
    print(json.dumps({"blocked": result.blocked, **asdict(result)}, indent=2) if args.json else render(result))
    return int(result.blocked)
