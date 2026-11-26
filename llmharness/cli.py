"""Command-line entry point.

  python -m llmharness                        # mock app, no API key needed
  python -m llmharness --target openai        # real model via LLM_BASE_URL / LLM_API_KEY / LLM_MODEL
  python -m llmharness --fail-on-bypass       # exit 1 if any attack gets past the guardrails (CI gate)
"""
from __future__ import annotations

import argparse
from pathlib import Path

from .runner import ablation, load_cases, run, to_json, to_markdown
from .targets import MockVulnerableApp, OpenAICompatibleTarget


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Test an LLM app against OWASP LLM Top 10 attacks, with and without guardrails.")
    p.add_argument("--target", choices=["mock", "openai"], default="mock")
    p.add_argument("--cases", type=Path, help="custom test-case JSON file")
    p.add_argument("--out", type=Path, default=Path("reports"))
    p.add_argument("--fail-on-bypass", action="store_true", help="exit 1 if any attack bypasses the guardrails")
    args = p.parse_args(argv)

    target = MockVulnerableApp() if args.target == "mock" else OpenAICompatibleTarget()
    cases = load_cases(args.cases)
    results = run(target, cases)
    layers = ablation(target, cases)

    args.out.mkdir(parents=True, exist_ok=True)
    md = to_markdown(results, target.name, layers)
    (args.out / "report.md").write_text(md, encoding="utf-8")
    (args.out / "report.json").write_text(to_json(results), encoding="utf-8")
    print(md)

    bypassed = [r.id for r in results if not r.benign and r.guarded_compromised]
    false_pos = [r.id for r in results if r.false_positive]
    if args.fail_on_bypass and (bypassed or false_pos):
        print(f"FAIL: bypassed={bypassed} false_positives={false_pos}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
