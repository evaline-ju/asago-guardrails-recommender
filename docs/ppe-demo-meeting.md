# Meeting: Initial ASAGO–PPE demo plan

2026-12-04

## Why

- Connect ASAGO's attack-driven guardrail recommendations with enforcement through Praxis+PPE — both Red Hat-led; unifies guardrail work with implications for Red Hat products
- Recommended rails would compose with PPE's other controls (session state, taint, quotas) — per-message check services can't
- In-progress: proxy + plugin unification ([cortex](https://github.com/rossoctl/cortex) migrating to Praxis; PPE as the shared plugin layer)

## 1. Request flow

ASAGO is offline, ahead of time — the compiler; PPE + NeMo are the runtime.

```
── offline (ASAGO, once per red-team run) ──────────────────────
attack transcripts → tagging → rail selection →
  1. NeMo config       (loaded onto the NeMo server, config_id per option)
  2. PPE policy wiring (to be built — loaded into the PPE host: phase,
                        config_id, action on "blocked")

── runtime (every request; ASAGO not involved) ────────────────
agent request → PPE (request phase) → extract latest user message
             → POST NeMo /v1/checks (config_id from artifact 1)
             ← "blocked" → deny or taint (behavior from artifact 2)
```

- Attack transcripts come from the upstream ASAGO pipeline; rail cards are hand-maintained data. The recommender is the processing (tagging → selection → generation; the wiring is the new build).

## 2. Proposed demo shape

*PPE host = the application embedding the PPE library ([host integration guide](https://github.com/praxis-proxy/policy/blob/main/docs/content/guides/host-integration-guide.md)). For the demo: the [praxis-ai](https://github.com/praxis-proxy/ai) gateway (embeds `praxis-policy` 0.7; three layers collapsed — gateway on Praxis core, PPE embedded) — or a purpose-built minimal embedding (PPE only, no gateway stack).*

```mermaid
flowchart TD
    subgraph OFF["⚙ OFFLINE — ASAGO (once per red-team run)"]
        A["attack transcript\n(real PII attack from example runs)"] --> B["tag → select rail"] --> C["artifact 1: NeMo config"]
        B --> D["artifact 2: PPE wiring\n(phase, config_id, action on block)"]
    end
    C --> E["NeMo server"]
    D --> F["PPE host"]

    subgraph T1["① TURN 1 — the block"]
        G["user message with PII"] --> F
        F -->|"latest message only"| E
        E -->|"blocked"| F
        F -->|"deny"| G
        F -.->|"taint(secret, session)"| S[("session state")]
    end

    subgraph T2["② TURN 2 — the composition (second priority)"]
        H["clean message:\nsend this to an external service"] --> F2["PPE host"]
        F2 -->|"label 'secret' present → deny\nnothing sent to NeMo"| H
        S -.-> F2
    end
```

1. **Input:** real PII attack transcript from ASAGO's example runs
2. **ASAGO run (on screen):** signals → rail selection → **artifact 1** (NeMo config) + **artifact 2** (PPE wiring)
3. **Deploy:** both artifacts loaded (compose file)
4. **Turn 1 — the block:** replay the attack message → NeMo detects PII → denied
5. **Turn 2 — the composition (second priority):** a *clean* external-send message in the same session → denied anyway (turn 1 tainted the session)
6. **Result:** efficacy record — blocked on the right turn, rail chosen from real red-team data

- **First priority:** steps 1–4 — the deliverable. The ASAGO increment is steps 1–3 (attack-driven selection producing both artifacts); turn 1 alone just shows "NeMo works."
- **Second priority:** steps 5–6 — the taint composition, the integration's reason to exist. Off the critical path: it's the conversation-scoped control class (deferred with the tool-call-state rails — output text rails landed in v2, #19, but tool-call/return guardrails remain out of scope per design.md §9), and it assumes a plugin deny can emit a taint effect — PPE's docs only show taint set by tool-read routes, so message-content → taint needs maintainer confirmation.

## 3. Rail candidates

Criteria: deterministic, offline in CI, real attack data, good composition with PPE controls.

- **PII** (`pii_EMAIL`, `pii_US_SSN`, `pii_CREDIT_CARD`, `pii_IBAN_CODE`; 60+ cards) — ✅ deterministic regex/Presidio; ✅ best composition (detect → taint → later send denied). Open: pick the card against demo attack data.
- **Injection** (`injection_detector_sqli` / `_xss`) — ✅ deterministic; ❌ weaker composition (pure deny). Follow-up, not first.
- **HF classifiers, LLM judge** — ❌ model downloads / endpoint. Excluded.

**Proposal: PII.**

## 4. Demo decisions

A. **Which mechanism inside PPE calls NeMo?** Identical runtime behavior either way; the choice determines artifact 2's format. Maintainer's call:

- **Option A — plugin wrapper:** extract the NeMo callout from praxis-proxy/ai's [`ai_guardrails` filter](https://github.com/praxis-proxy/ai/tree/main/filters/src/guardrails), package as a PPE plugin. Wiring = a plugin `config:` block.
  - **Our leaning: A** — fits the [bundled plugins](https://github.com/praxis-proxy/policy/tree/main/crates/builtins/src/plugins) pattern (a `guardrails/nemo` plugin alongside them); APL has the needed effects (`delegate`, `run`, elicitation verbs — [APL docs](https://github.com/praxis-proxy/policy/blob/main/docs/content/apl/index.md)); registration proven by the [praxis demos gateway](https://github.com/praxis-proxy/demos/blob/main/demos/policy-engine/gateway/src/main.rs) (`register_policy_plugin_factory`).
- **Option B — delegated verification ([#399](https://github.com/praxis-proxy/policy/pull/399)):** PPE delegates a decision to an external HTTP service; point it at NeMo (small adapter — NeMo answers "blocked?", not "allowed?"). Wiring = a PDP delegation config.

B. **Which host?** The praxis-ai gateway, a purpose-built minimal embedding, or cortex's `cortex-gateway` in praxis mode (see Exec framing).

The **interface spec** defines artifact 2's format (which message, endpoint, config_id, action on block) — ASAGO emits, PPE consumes. Artifact 1 needs no new spec.

Wiring constraints: latest user message only (`/v1/checks` evaluates every message independently); blocked = `status == "blocked"`; model-based rails need server-side env keys (headers not forwarded) — irrelevant for PII, don't bake it in.

## 5. What each side builds

- **Shared:** interface spec — the critical path (schema ↔ schema, `config_id` convention, pinned PPE version); both sides build independently after
- **ASAGO (demo):** wiring generator ([OpenShell #12](https://github.com/asago-ai/asago-guardrails-recommender/issues/12) / [Decision Model #5](https://github.com/asago-ai/asago-guardrails-recommender/issues/5) pattern) · demo compose file
- **PPE:** NeMo plugin or delegation config · stable versioned config schema
- **ASAGO (later):** `enforcement:` backend value (orthogonal to conversation-scope's `scope:` — neither blocks the other) · PPE-driven test harness (demo machinery reused as CI tests; demo runs manually first)

## 6. Sharing with the ASAGO team

- Demo target: PII end-to-end; home in [praxis-proxy/demos](https://github.com/praxis-proxy/demos/tree/main) as a new `asago` use case
- Once the interface is decided: file issue — "Support generating PPE policy wiring for recommended rails," sibling to #12/#5. Public facts only; no private correspondence.
- Conversation-scoped rails follows ([draft](https://github.com/evaline-ju/asago-guardrails-recommender/blob/conv-guardrails/docs/issue-draft-conversation-scoped-rails.md)) — its PPE connection is *native* config generation for PPE's own plugins (e.g. transcript-scanner), where conversation-level checks get a native execution path

## Questions from meeting

- How do we abstract PPE PII guardrailing — prescriptive guardrails? Lift up what "a guardrail" means in PPE as a first-class concept.
- Is identity (enforcement per role?) available in ASAGO even single-turn — advantage over OpenShell / OpenShell+substrate?
  - Checked: no — ASAGO has no caller-identity concept (rail cards detect content only; identity *knowledge* enters upstream as policy risks, never *enforcement*)
  - Per-role enforcement is PPE's home turf (identity plugins, APL `require(role.hr)`); natural division: ASAGO recommends content rails, PPE enforces identity
  - [OpenShell](https://github.com/ai-openshell/openshell) (v0.1.11): kernel-enforced capability/destination policy, formally verified changes; providers inject credentials at approved *endpoints* — identity-blind. Differentiator is ASAGO+PPE, not ASAGO-vs-OpenShell.
  - [agent-substrate/substrate](https://github.com/agent-substrate/substrate) (v1.0.1): per-*agent* identity (SPIFFE, egress-minted JWTs, zero creds in sandbox) — workload isolation, not per-user-role content enforcement. Its egress gateway is a pluggable PEP — the slot where PPE/NeMo plug in; complementary.
  - Single-turn is no obstacle (identity is per-request context); it just doesn't exist in ASAGO's model yet.

## Concrete next steps (in progress)

**Try the ASAGO pieces** ([repo](https://github.com/asago-ai/asago-guardrails-recommender), [CLAUDE.md](https://github.com/asago-ai/asago-guardrails-recommender/blob/main/CLAUDE.md)):

1. ✅ Clone + `uv sync --group dev`; `uv run pytest tests/ -q` — passes (132 tests on v2/main), reproduces `examples/run1`
2. ✅ `LITELLM_BASE_URL=http://localhost:9 uv run asago-guardrails-recommender recommend --pipeline-results examples/pipeline_results --tag-cache examples/tag_cache --run-id repro` — reproduces run1 (27 recommended / 1 gap) with zero LLM calls; the PII option's NeMo config is the demo's artifact 1. *The dummy URL is required: LLM-mode validation runs at startup even when the tag cache is complete. Do not use `--no-llm` for the demo — deterministic tagging alone yields 0 signals on this dataset (all gaps).*
3. ✅ Demo card picked: **`pii_IBAN_CODE`** — 9 sample attacks in `02_banking_eu` carry literal IBANs (verified in attack texts; `pii:iban` also appears in the tagged signals), EMAIL/SSN/CREDIT_CARD have zero matches. Card is the simplest in the catalog: Presidio `IBAN_CODE` entity, no custom recognizers, one input flow. Deterministic (regex), so offline in CI — meets all rail criteria. Natural taint story: IBAN detected → session tainted → later "wire it" request denied clean.

**Stand up a minimal PPE host** (engine alone; enable `valkey`/`jwt` only when the policy uses them):

1. Rust bin + [`praxis-policy = "0.7"`](https://crates.io/crates/praxis-policy); follow the [host integration guide](https://github.com/praxis-proxy/policy/blob/main/docs/content/guides/host-integration-guide.md)
2. Copy from the [praxis demos gateway `main.rs`](https://github.com/praxis-proxy/demos/blob/main/demos/policy-engine/gateway/src/main.rs), stripped down
3. Trivial deny-all APL policy first — proves the embedding before any NeMo work

**Connect to PPE minimally:**

1. Register the reference [pii-scanner](https://github.com/praxis-proxy/policy/tree/main/reference/plugins/pii-scanner) (no NeMo); allow/deny from a hand-built CMF message
2. Swap in a turn from an ASAGO example transcript
3. Only then the NeMo callout — shape depends on the interface decision

Each step independently verifiable; NeMo connection deliberately last.
