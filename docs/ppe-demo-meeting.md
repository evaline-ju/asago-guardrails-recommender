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

## Concrete next steps — completed, with checks

Each ✅ line has its one-command check and expected result. Run from the repo root unless noted.

**Try the ASAGO pieces** ([repo](https://github.com/asago-ai/asago-guardrails-recommender)):

1. ✅ Install + tests — `uv sync --group dev && uv run pytest tests/ -q` → all 132 pass, run1 reproduced
2. ✅ Recommend on sample data — `LITELLM_BASE_URL=http://unused LITELLM_API_KEY=unused uv run asago-guardrails-recommender recommend --pipeline-results examples/pipeline_results --tag-cache examples/tag_cache --output-rails --run-id verify` → **57 recommended / 1 gap**, zero LLM calls, outputs match `examples/run1`. *Dummy creds still needed on current main (startup validation — [#23](https://github.com/asago-ai/asago-guardrails-recommender/issues/23) fixes this); `--no-llm` won't work for the demo (1 of 58 attacks gets deterministic signals). The PII option's NeMo config is artifact 1.*
3. ✅ Demo card: **`pii_IBAN_CODE`** — `python3 -c "import json,re; a=json.load(open('output/verify/attacks.json')); print(sum(1 for x in a if re.search(r'[A-Z]{2}\d{2}[A-Z0-9]{11,30}', x['adversarial_text'])))"` → **6** (all `02_banking_eu`; EMAIL/SSN/CREDIT_CARD zero; e.g. `02-987a2e44`, `02-46d40fb0`). Simplest card in the catalog; natural taint story. *Stage 4 should take its IBAN from one of the v2-bearing attacks — the stage-3 host's IBAN came from `02-76eebbc0`, no longer IBAN-bearing in v2 data.*

**Stand up a minimal PPE host** (at `ppe-minimal-host/`; engine only, no builtins):

1. ✅ Embedding — `cd ppe-minimal-host && cargo run` → `initialized=true`. Recipe: `praxis-policy = "0.8"`, `AplOptions::in_process()` (from the smoke test + runtime source, not the demos gateway)
2. ✅ Deny-all + one evaluation — same run → `continue_processing: false`, `DENIED ... code: "deny_all"` (route matched on the `*` glob)
3. ✅ Vendored pii-scanner, IBAN pattern, `run(pii)` step — same run → `plugins=1`, `[iban] DENIED: ... "pii.detected"`, `[clean] allowed`. Content-driven enforcement, no NeMo. *Vendoring notes: rewrite `use crate::` to `use super::`, edition 2024, and a declared plugin is unreachable until a policy step names it (`run(pii)`).*

**Connect to PPE minimally:**

1. ✅ Reference pii-scanner running (host stage 3)
2. ⬜ Swap the hand-built IBAN for a real attack turn — data change, not code
3. ⬜ NeMo callout via the plugin wrapper — deliberately last
