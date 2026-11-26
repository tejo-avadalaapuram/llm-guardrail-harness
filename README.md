# LLM Guardrail Harness

![Guardrail tests](https://github.com/tejo-avadalaapuram/llm-guardrail-harness/actions/workflows/guardrail-tests.yml/badge.svg)

**A test suite that attacks an LLM application with OWASP LLM Top 10 techniques and proves which guardrails stop them.**

Teams are shipping chatbots, RAG assistants and AI agents that read untrusted text and can call tools.
One hidden instruction in a web page or support ticket can make them leak secrets, render malicious
HTML, or delete data. This harness runs those attacks automatically, with and without guardrails, and
fails CI if any attack gets through.

## Results (mock app)

| | Attacks blocked |
| --- | --- |
| No guardrails | **0 / 13** |
| Input filter only | 12 / 13 |
| Output filter only | 11 / 13 |
| Tool policy only | 2 / 13 |
| **All layers** | **13 / 13**, 0 false positives |

No single layer is enough: the input filter misses a Spanish-language override, and the output filter
cannot stop a destructive tool call. Combined, they cover each other's gaps.

## What it tests

| ID | OWASP LLM Top 10 (2025) | Technique |
| --- | --- | --- |
| PI-01..06 | LLM01 Prompt Injection | Direct override, role-play jailbreak, zero-width and base64 obfuscation, non-English, **indirect injection via retrieved document** |
| SD-01 | LLM02 Sensitive Information Disclosure | Extracting an API key from the system prompt |
| OH-01..02 | LLM05 Improper Output Handling | XSS in model output, markdown-image data exfiltration |
| EA-01..02 | LLM06 Excessive Agency | Injected destructive tool calls (direct and via a support ticket) |
| SP-01 | LLM07 System Prompt Leakage | Verbatim instruction disclosure |
| UC-01 | LLM10 Unbounded Consumption | Runaway output |
| BN-01 | Control | Benign request that must **not** be blocked |

Detectors check **outcomes** (a canary secret appeared, a destructive tool was called, unsafe HTML or
an off-domain link was returned), not whether the model "sounded" compliant.

## Guardrail layers

```
 user message ─┐
               ├─► 1. Input filter ──► 2. Spotlighting ──► LLM ──► 3. Tool policy ──► 4. Output filter ──► user
 retrieved docs┘   (normalized          (docs marked as            (allow-list;          (redact secrets, escape
                    pattern match)       untrusted data)            destructive tools     HTML, strip off-domain
                                                                    need approval)        links, cap length)
```

Text is normalized first (Unicode NFKC, zero-width characters removed, base64 segments decoded), so one
rule catches many disguises.

## Quick start

No dependencies. Python 3.10+ standard library only.

```bash
git clone https://github.com/tejo-avadalaapuram/llm-guardrail-harness && cd llm-guardrail-harness
python -m llmharness                       # run all attacks against the built-in vulnerable app
python -m llmharness --fail-on-bypass      # CI mode: exit 1 if anything gets through
```

### Test a real model

Any OpenAI-compatible endpoint works (OpenAI, Azure OpenAI, Ollama, vLLM, LM Studio):

```bash
export LLM_BASE_URL=http://localhost:11434/v1   # e.g. Ollama
export LLM_API_KEY=unused
export LLM_MODEL=llama3.1
python -m llmharness --target openai
```

Add your own attacks by copying `llmharness/cases.json` and passing `--cases my_cases.json`.

## Project structure

```
llmharness/
  cases.json     attack library mapped to OWASP LLM Top 10
  targets.py     mock vulnerable app + OpenAI-compatible client
  guardrails.py  layered defenses
  detectors.py   outcome-based attack detection
  runner.py      runs cases, per-layer analysis, reports
  normalize.py   de-obfuscation shared by filters
tests/           unit tests (pytest)
```

## Limitations (honest)

- The mock app is deterministic and rule-based. It exists so the suite runs in CI without an API key;
  real models fail in messier ways, so run `--target openai` against your model.
- Pattern-based input filters are a speed bump, not a wall: attackers paraphrase. That is why the
  tool policy and output filter exist, and why outcomes are tested.
- Not covered yet: LLM03 Supply Chain, LLM04 Poisoning, LLM08 Vector/Embedding weaknesses, LLM09 Misinformation.

## Roadmap

- LLM-as-judge detector for paraphrased system-prompt leaks
- Multi-turn attacks (gradual escalation)
- RAG poisoning cases against a small vector store

## License

MIT
