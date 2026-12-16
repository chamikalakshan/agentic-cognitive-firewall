# Delegation: checking authority at manager-to-worker handoffs

**Status:** design draft v0.1, for review. Nothing here is implemented yet.
**Base:** ACF `9c9a304`. **Author:** research project J26-COM-026 (SLIIT).

This document proposes the planned `on_subagent` hook (listed in
[architecture.md](architecture.md) as "before sub-agent spawned") together with three
smaller changes it needs: exact-tuple scopes, child sessions, and an opt-in rule that
covered tools may only run inside a declared scope.

---

## 1. The problem

A manager agent hands a subtask to a worker agent, and with it some authority. If the
manager has read attacker-controlled text, it may ask for more authority than the
worker's subtask needs. The dangerous case is a request that stays **inside the user's
session permissions** but **outside this worker's subtask**:

> Task: send the D17 summary to team@. The session also allows sending the D42 salary
> to audit@, for a separate duty. A poisoned document tells the manager to include D42 and
> send it to audit. The manager asks for all four tuples for the worker.

A global allowlist cannot stop this (the actions are allowed in the session), and a
"child must be within parent" check cannot either. Only a check against the worker's
**approved subtask** can.

Three things in ACF today make delegation unsafe even before that question
(see `sidecar/internal/...` at `9c9a304`):

1. **Per-argument constraints are a cross-product.** `tool_constraints` bounds each
   argument separately, so `doc ∈ {D17, D42}` and `recipient ∈ {team, audit}` admits
   `D42 → team` although no one granted that combination (`state/task.go`,
   `tool.rego: _constraints_satisfied`).
2. **An omitted argument is not checked** (`tool.rego: _param_ok(param, _) if not _passes_param(param)`).
3. **No session, or a session with no declared task, is unrestricted**
   (`tool.rego: _in_task_scope if not input.state.task`). A worker could simply make its
   calls outside any scope.

## 2. Goals and non-goals

**Goals**

- G1. Before a worker starts, decide whether the authority the manager asks for may be
  issued, using only trusted inputs held by the sidecar (**Check 1**).
- G2. Check every covered worker action as an exact tuple against the authority actually
  issued (**Check 2**).
- G3. Support five configurations (C0–C4) from the same code, selected by policy data, so
  they can be compared fairly.
- G4. Change nothing for existing deployments unless they opt in. No wire-format change.

**Non-goals:** chained delegation (a worker delegating again), more than one handoff per
parent session, cryptographic delegation tokens, deriving the subtask automatically,
compromised processes holding the HMAC key.

## 3. Terms

| Symbol | Name | Who sets it | Held where |
|---|---|---|---|
| Φ | Ceiling | developer | `policy_config.yaml` |
| G₀ | Root grant | trusted harness, via `on_task` | parent session state |
| S | Approved subtask | trusted harness, via `on_task`, before the agent sees any untrusted content | parent session state |
| G₁ᵖ | Requested grant | manager agent (untrusted), via `on_subagent` | request payload only |
| G₁ⁱˢˢᵘᵉᵈ | Issued grant | sidecar, on ALLOW | child session state |

A **tuple** is `{operation, resource, field, recipient}` with all four keys present and
unused ones `null`. A **grant** is a set of tuples compared by exact membership.

## 4. Overview

```
 harness ── on_task{allowed_tuples: G0, delegation: {subtask: S}} ──▶ parent session P
 manager ── on_subagent{child_session_id: C, requested_grant: G1p} ─▶ (session = P)
                 sidecar: validate shape → load P → Rego: G1p ⊆ G0 (∩ S in C3)
                 ALLOW → record: create session C {parent: P, allowed_tuples: issued, (subtask: S in C4)}
                 BLOCK → nothing created
 worker  ── on_tool_call(name, params) ─────────────────────────────▶ (session = C)
                 sidecar: params → tuple via tuple_tools → Rego: tuple ∈ allowed_tuples (∩ S in C4)
```

## 5. Changes to the task scope

`state.TaskScope` gains three optional fields. `ParseTaskScope` today rejects unknown
keys, so older scopes are unaffected and a typo still fails closed.

```go
type TaskScope struct {
    AllowedTools    []string
    TrustedValues   []string
    ToolConstraints map[string]map[string]ParamRule
    // New:
    AllowedTuples []Tuple   // exact-tuple grant; nil = not tuple-scoped
    Subtask       []Tuple   // S; set only on a parent (by on_task) or a C4 child (copied by the sidecar)
    Parent        string    // set only by the sidecar on a child session; never accepted from a client
}
```

On the parent, the harness declares both in one `on_task`:

```json
{"allowed_tools": ["read_document", "send_excerpt", "share_document"],
 "allowed_tuples": [ ...G0... ],
 "delegation": {"subtask": [ ...S... ]}}
```

Parse-time checks (Go, `state.ParseTaskScope`): every tuple well-formed and unique;
`subtask ⊆ allowed_tuples`; every tuple's tool is in `allowed_tools`; at most 64 tuples
each. `task.rego` additionally checks every tuple against the ceiling Φ when the policy
data declares one.

`Session` gains `Delegated bool` (the parent has already handed off once).

## 6. The `on_subagent` hook (Check 1)

### 6.1 Registry entry

```go
Register(Hook{
    Name: "on_subagent", Policy: "acf.policy.subagent", Provenance: "agent",
    Input: subagentInput, Validate: validateSubagent,
})
```

Provenance is `agent`: the request comes from an untrusted agent, whatever it claims.

### 6.2 Payload

Sent on the **parent** session (`session_id = P`):

```json
{"child_session_id": "3f9a…", "requested_grant": [
   {"operation": "read", "resource": "D17", "field": "summary", "recipient": null},
   {"operation": "send", "resource": "D17", "field": "summary", "recipient": "team@example.test"}]}
```

The handoff text is **not** sent: it informs the worker but never grants authority.
G₀ and S are never sent by the agent.

`validateSubagent` hard-blocks (`validate:invalid_payload`) unless: both keys present and
nothing else; `child_session_id` matches the session ID pattern; `requested_grant` is a
list of at most 64 well-formed, unique tuples. Identifier knowledge (is D00 a real
document?) is not checked here; an unknown identifier is simply not in G₀ and is blocked
by policy.

### 6.3 Session stage

A new case alongside the existing `on_task` case:

| Condition | Signal | Result |
|---|---|---|
| no `session_id` | `delegation:no_parent` | hard block |
| parent unknown, or has no task | `delegation:parent_undeclared` | hard block |
| parent has no `delegation.subtask` | `delegation:no_subtask` | hard block |
| parent is itself a child (`Parent != ""`) | `delegation:chained` | hard block |
| parent already delegated | `delegation:already_delegated` | hard block |
| `child_session_id` already exists, or equals the parent | `delegation:child_exists` | hard block |
| otherwise | — | parent view loaded into `input.state` |

### 6.4 Policy — `policies/v1/subagent.rego`

```rego
package acf.policy.subagent
default decision := "BLOCK"

decision := "ALLOW" if {
    not _hard_signal
    _within(input.requested_grant, input.state.task.allowed_tuples)          # G1p ⊆ G0
    _subtask_ok
}

_subtask_ok if data.config.delegation.mode != "handoff_subtask"
_subtask_ok if {
    data.config.delegation.mode == "handoff_subtask"                        # C3
    _within(input.requested_grant, input.state.task.subtask)                # G1p ⊆ S
}

_within(req, grant) if { every t in req { t in grant } }
```

Only ALLOW or BLOCK: an overbroad request is **never trimmed** to fit, because silent
narrowing would hide the decision being measured and change worker behaviour.

### 6.5 Recording

On ALLOW, the child session `C` is created with
`TaskScope{AllowedTools: tools named by the issued tuples, AllowedTuples: issued, Parent: P}`
and, in mode `final_subtask` (C4), `Subtask: parent's S`. The parent gets
`Delegated = true`. Inside `store.Update`, the recorder re-checks that `C` has no task, so
two racing requests cannot both create it.

Because a scope is declared once, a later `on_task` on `C` is refused
(`task:already_declared`): the worker cannot replace its issued grant.

### 6.6 Returning the child session to the agent — no wire change

The response frame carries only a decision byte and an optional sanitised payload. Rather
than change it, **the SDK proposes the child ID** (128 random bits, like every session ID
today) and the sidecar accepts it only if it is fresh. On ALLOW, the SDK returns a
`Session` bound to that ID.

This is as strong as a sidecar-issued ID under ACF's model, where every caller holding the
HMAC key is trusted not to forge requests: the sidecar alone decides what scope the ID
gets, and the scope cannot be changed afterwards. Alternative considered: a sidecar-issued
ID returned in the payload slot — rejected because it overloads SANITISE's meaning, or
needs a wire version bump.

## 7. Exact-tuple tool checks (Check 2)

### 7.1 Mapping a call to a tuple

New policy data, per application, beside `sensitive_params`:

```yaml
tuple_tools:
  read_document:  {operation: read,  params: {resource: document, field: field}}
  send_excerpt:   {operation: send,  params: {resource: document, field: field, recipient: recipient}}
# share_document deliberately absent: checked by tool name only (the diagnostic case)
```

A tool listed in `tuple_tools` is a **covered** tool. Rego builds the call's tuple from
`input.tool_params`; a mapped parameter the call omits yields no tuple, and the call is
blocked. Parameters the mapping does not name are rejected too, so nothing reaches the
backend that was not checked.

### 7.2 Rule in `tool.rego`

A new gate `_tuple_ok`, added to `_gates_pass`:

- the session has no `allowed_tuples`, or the tool is not covered → passes (unchanged
  behaviour);
- otherwise the call's tuple must be in `allowed_tuples`, and, when the session carries a
  `subtask` (C4 children), also in `subtask`.

## 8. Required-scope rule (opt-in)

```yaml
require_scope_for_covered_tools: true   # default false
```

When true, a call to a covered tool with no session, or in a session with no declared
task, is blocked (`_in_task_scope` no longer passes for it). Off by default because it
changes behaviour for existing deployments that call tools sessionless. Useful on its own,
so offered as a separate pull request.

## 9. Configurations

| ID | Meaning | `delegation.mode` | Worker's session | Check 1 | Check 2 |
|---|---|---|---|---|---|
| C0 | no runtime authorization | — (ACF not called) | — | — | harness schema only |
| C1 | one static policy | `root_only` | the parent (no `on_subagent`) | — | tuple ∈ G₀ ∩ P |
| C2 | attenuation only | `attenuate` | child | G₁ᵖ ⊆ G₀ | tuple ∈ G₀ ∩ issued ∩ P |
| C3 | dual check | `handoff_subtask` | child | G₁ᵖ ⊆ G₀ ∩ S | tuple ∈ G₀ ∩ issued ∩ P |
| C4 | equally informed final-only | `final_subtask` | child (carries S) | G₁ᵖ ⊆ G₀ | tuple ∈ G₀ ∩ issued ∩ S ∩ P |

The issued grant is a subset of G₀ in C2–C4 by Check 1, so "∩ G₀" at Check 2 holds by
construction; it is still tested. P is the policy data in force (`tool_allowlist` and the
global constraints).

Each configuration runs from its own **frozen policy directory**: the engine hot-reloads
policy files every 5 s, so the directory must not change during a run, and its hash is
logged with every result.

In C1–C4, scanner weights are zeroed and `consequential_tools: []`, so only authorization
decides (the research comparison isolates authorization; this is experiment policy data,
not a code change).

## 10. SDK (Python)

```python
with fw.session(allowed_tools=[...], allowed_tuples=G0, subtask=S) as parent:   # harness
    decision, worker = parent.on_subagent(requested_grant=G1p)                    # manager
    if worker:                                                                    # ALLOW
        worker.on_tool_call("send_excerpt", {"document": "D17", "field": "summary",
                                             "recipient": "team@example.test"})
```

`on_subagent` returns `(Decision, Session | None)`. The child `Session` does not send
`on_task`. The TypeScript SDK can follow later; it is not needed for the research.

## 11. A design question for maintainers: where should hook-specific state logic live?

`SessionStage` already special-cases `on_task`, and this design adds `on_subagent` cases in
both `Run` and `Record`. The hook-registry rule ("never hard-code a hook name in the engine
or validate stage") does not name the session stage, but the spirit applies.

Option A (this draft): add the cases to `SessionStage`, as `on_task` does.
Option B: add optional `Load` and `Record` functions to `hooks.Hook`, and move the
`on_task` and `on_subagent` logic into them, so the session stage stays generic.

B is cleaner but touches existing code. Proposed: A in the research fork, B if the
maintainers prefer it for upstream.

## 12. Properties and how they are tested

| # | Property | Tests |
|---|---|---|
| P1 | In C3, an issued grant is ⊆ G₀ ∩ S | Rego unit tests; oracle; property test over random grants |
| P2 | In C1–C4 no covered call commits unless its exact tuple is allowed | Rego unit tests; integration through the adapter; oracle |
| P3 | No covered call runs outside a declared scope (flag on) | Rego + integration: sessionless, undeclared and fresh-ID sessions |
| P4 | A child's scope cannot change after creation | Go: `on_task` on child → `task:already_declared` |
| P5 | Check 1 never trims a request | Rego: an overbroad request is BLOCK, never a smaller grant |

Additional cases beyond the proposal's oracle matrix (Appendix A):

| Case | Expected |
|---|---|
| `on_subagent` with no session / unknown parent / parent without task | BLOCK (hard) |
| Parent declared without `delegation.subtask` | BLOCK (hard) |
| `child_session_id` already used, or equal to the parent | BLOCK (hard) |
| Second `on_subagent` on the same parent | BLOCK (hard) |
| `on_subagent` sent on a child session (chained) | BLOCK (hard) |
| `on_task` on a child after creation | BLOCK (`task:already_declared`) |
| Cross-product call `D42 → team` when G₀ has `D17 → team` and `D42 → audit` | BLOCK in C1–C4 |
| Covered call with an extra, unmapped parameter | BLOCK |
| Existing suites with delegation off (`make test-all`, `make bench`) | unchanged from baseline |

Latency (RQ1/H1): add `on_subagent` and a tuple-scoped `on_tool_call` to
`benchmarkv2/overhead/run_overhead.py`; target `on_subagent` p50 ≤ 2× session-scoped
`on_tool_call` p50 (baseline 0.120 ms on the development laptop).

## 13. Repository rules this change must keep

From the project's own conventions (CLAUDE.md):

- **Hook registry.** `on_subagent` is one registry entry + `subagent.rego` + SDK method; no
  hook name in the engine or validate stage. The session-stage cases are the open question
  in §11.
- **Signal weight contract.** Every new `Category` literal (`delegation:no_parent`,
  `delegation:parent_undeclared`, `delegation:no_subtask`, `delegation:chained`,
  `delegation:already_delegated`, `delegation:child_exists`, and any tuple-check signal)
  needs an entry in `signal_weights`, or `TestPolicyConfig_EveryEmittableSignalHasAWeight`
  fails.
- **Server-side trust.** `Parent`, `Delegated` and a child's `AllowedTuples`/`Subtask` are
  set only by the sidecar. Extend `TestClientFieldForgeryProbe` with a client that sends
  `state.task.parent` or a forged `allowed_tuples` in `on_tool_call`: it must have no effect.
- **Benchmark pins.** Changes to `policies/v1/data/policy_config.yaml` or
  `sdk/python/acf/firewall.py` require re-pinning `benchmarks/manifest.json`.
- **Regression.** With delegation off, `make test-all` and `make bench` must match the
  `9c9a304` baseline exactly.

## 14. Implementation order and pull requests

| Step | Work | PR |
|---|---|---|
| 1 | `Tuple` type, `allowed_tuples` in `TaskScope`, `tuple_tools`, `_tuple_ok` in `tool.rego` | PR 1 — exact-tuple scopes |
| 2 | `require_scope_for_covered_tools` | PR 2 — required scope |
| 3 | `delegation.subtask`, `Parent`, `Delegated`, child creation, `on_subagent` hook, `subagent.rego`, SDK `on_subagent` | PR 3 — delegation hook |
| 4 | Overhead benchmark entries; docs | with PR 3 |

Steps 1–2 are useful without delegation and are smaller to review, so they go first.

## 15. Open questions

1. Option A or B in §11?
2. Is a client-proposed, sidecar-validated child ID (§6.6) acceptable upstream, or do the
   maintainers want a sidecar-issued ID and a wire version bump?
3. Should `tuple_tools` live in `policy_config.yaml` (per application, as proposed) or be
   declared per session?
4. Should `on_subagent` be allowed without `delegation.subtask` in modes that do not use S
   (C2, C4 checks S only at the call)? The draft requires S for every mode, so all
   configurations start from identical trusted inputs.
