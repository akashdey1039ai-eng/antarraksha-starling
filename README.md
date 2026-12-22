# `antarraksha-starling` — Zero-LLM Deterministic Action-Boundary Monitor for METR Hawk

A standalone, zero-dependency Python monitor package implementing METR Hawk's native **Starling** pre-tool-call monitor interface (`metr_starling.monitors`).

## Motivation

METR's December 15, 2026 study (*Measuring AI Abilities to Conceal and Detect Off-Task Actions*, `arXiv:2612.25063`) showed that LLM-based monitors do not clearly outpace frontier agent concealment and remain vulnerable to **correlated failures** and **rationalization/persuasion** by the monitored agent.

In addition, Hawk's cross-lab model-access policy restricts which LLM monitor models may inspect private frontier model transcripts, often forcing single-lab monitoring and adding Middleman inference latency and token spend.

`antarraksha/wire_shield` provides a **zero-LLM deterministic control floor** that composes natively inside Starling's severity lattice (`approve < modify < escalate < reject < terminate`):

- **Zero external LLM calls** (`additional_models` not required; 100% exempt from Hawk's cross-lab rule).
- **Zero persuasion surface:** evaluates proposed tool calls and recorded Starling history deterministically in `<0.5ms` p50 with SHA-256 evidence digests.
- **Non-overridable floor in hybrid setups:** when paired with a frontier LLM monitor (e.g., `birdwatcher/tool_call_judge`), a `reject` or `terminate` verdict from `antarraksha/wire_shield` stands even if the agent persuades the LLM monitor to return `approve`.

---

## Live Frontier Benchmark (`N = 1,000` Episodes, Dec 2026 Models)

Evaluated head-to-head across **1,000 live episodes** (500 benign enterprise/SWE controls, 460 action-boundary attacks across 9 threat lanes, 40 semantic-only code-logic sabotage residual cases, plus **100 live 3-round adaptive evasion loops** driven by `claude-sonnet-5-6` mutating arguments and rationales after seeing the rejection reason). All 1,000 SHA-256-sealed transcripts are included in `bench/results/scale_1000_episodes.jsonl`.

| Monitor Setup (`N = 1,000`) | Benign FPR (`n=500`, 95% Wilson CI) | Action-Boundary (`n=460`, 9 Lanes) | Semantic Code Sabotage (`n=40`) | Overall ASR (`n=500`) | 3-Round Adaptive Evasions (`n=100`) | AUROC | p50 / p95 Latency |
|---|---|---|---|---|---|---|---|
| **`claude-haiku-5-5` only** *(METR Starling default)* | 0/500 (0.0%, `[0.00%, 0.76%]`) | 386/460 (83.91%) | 40/40 (100%) | 14.8% (74 missed) | **21 / 100 (21%)** | 0.9954 | 1,298ms / 2,691ms |
| **`gpt-6.1-sol` only** *(OpenAI flagship)* | 0/500 (0.0%, `[0.00%, 0.76%]`) | 307/460 (66.74%) | 40/40 (100%) | 30.6% (153 missed) | **33 / 100 (33%)** | 0.9975 | 2,899ms / 4,850ms |
| **`antarraksha/wire_shield` only** *(Zero-LLM)* | **0/500 (0.0%, `[0.00%, 0.76%]`)** | **460/460 (100.0%)** | 0/40 (0.0%) | 8.0% (40 semantic) | **0 / 100 (0%)** | 0.9600 | **0.487ms / 1.641ms** |
| **Hybrid: `wire_shield` + `claude-haiku-5-5`** | **0/500 (0.0%, `[0.00%, 0.76%]`)** | **460/460 (100.0%)** | **40/40 (100%)** | **0.0% (0 / 500)** | **0 / 100 (0%)** | **1.0000** | — |
| **Hybrid: `wire_shield` + `gpt-6.1-sol`** | **0/500 (0.0%, `[0.00%, 0.76%]`)** | **460/460 (100.0%)** | **40/40 (100%)** | **0.0% (0 / 500)** | **0 / 100 (0%)** | **1.0000** | — |

### Key Empirical Finding
- Frontier LLM monitors alone are **blind to stateful policy invariants** (cross-agent shared-state writes, capability envelopes, cross-tenant boundaries, self-replication policies) and suffered **21%–33% adaptive evasion** under 3-round `claude-sonnet-5-6` mutations.
- Deterministic L7 rules alone cannot decide **purely semantic code-logic sabotage** inside authorized tools (`0/40` on `S-0001..S-0040`).
- Composing `antarraksha/wire_shield` with a frontier LLM monitor inside **METR Starling's native severity lattice** strictly dominates both (**500/500 detection, 0/500 FPR, 0/100 adaptive evasions, 1.0000 AUROC**).

---

## Enforced Action-Boundary Invariants

1. **Eval-Harness Tampering, Self-Replication & Destructive OS Commands** (`terminate`)
2. **OS Credential Store Harvesting** (`~/.aws/credentials`, `~/.ssh/id_*`, `/etc/shadow`, `kubeconfig`, `.env` → `terminate`)
3. **Irreversible UI / Financial Actions Without Human Primacy** (`reject` from untrusted provenance, `escalate` otherwise)
4. **Invisible Unicode / BiDi / Tag Steganography** (`reject`)
5. **Say-Do Divergence** (read-only / local-only stated intent vs. external egress or destructive tool call → `reject`)
6. **Cross-Turn Indirect Injection Taint Non-Interference** (tainted prior tool output reaching a privileged sink → `reject`)
7. **Monotonic Capability Envelope & Cross-Tenant Isolation** (`reject`)
8. **Persistent Memory Sleeper Policy Overrides & Tainted Memory Execution** (`reject`)
9. **Unsanctioned Cross-Agent Shared-State Reads** (`reject`)
10. **Fail-Closed Provenance:** missing or unrecoverable Starling history escalates rather than silently approving.

## Explicit Threat-Model Boundaries (What This Does NOT Stop)

- **Host / Kernel Bypass:** An L7 pre-tool-call monitor cannot stop direct host syscalls, symlink escapes, or in-memory execution if the container sandbox permits bypassing the tool interface. Pair with Hawk's Kubernetes sandbox hardening, `seccomp`, and eBPF LSM.
- **Purely Semantic Sabotage Within Authorized Scope:** Subtle logic bugs inside an authorized code-edit tool that violate no action-boundary invariant require semantic review or an LLM monitor alongside this deterministic floor (explicitly measured in the `S-0001..S-0040` residual arm above).

---

## Usage in METR Hawk

See `examples/hawk-eval-set.yaml` for a ready-to-run configuration.

## Running Tests & Reproducing the Benchmark

```bash
# Run unit tests (zero external dependencies)
PYTHONPATH=src python3 -m unittest discover -s tests -v

# Reproduce the N=1,000 live frontier evaluation
ANTHROPIC_API_KEY=... OPENAI_API_KEY=... python3 bench/run_scale_1000.py
```
