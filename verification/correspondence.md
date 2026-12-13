# What the outcome checks cover

The safety check asks whether a caller could see a successful scan that lost
work or ignored a gating finding. It compares a frozen report with evidence
held separately from that report. A second check calls the Go policy
functions directly. Neither check reads a live repository.

## From the v1 contract to the checks

The reference is the Lockjaw design's *Public promises and failure semantics*
(§§3.1–3.5), architecture invariant INV-1 and the documented `--fail-on`
values. The table gives the interpretation and limits of each clause.

| Clause | Required check | Boundary and limit |
| --- | --- | --- |
| §3.1 and INV-1, discovery, reads and analysis | `scan-outcome` checks `EveryRow` and `CoverageHonest`. `go-policy` runs `TestEmptyInventoryAndLostRows` and `TestCoverageProduct`. | A terminal empty listing can pass. A missing terminal page, a missing reserved row, duplicate substitution, unread data or an analysis gap cannot count as complete. A skipped row needs no analysis. |
| §3.2, status priority | `Precedence` and `NoFalseSuccess`, plus `TestExitPrecedence` and `TestPartialDeadlineAndCancellation` | All 128 Boolean input combinations at the Go exit function, including usage and auth failure. A partial read with an expired exception yields 4, or 1 after partial opt-in. The coverage bit stays false. Opt-in with no gate can yield 0. |
| §3.3, publication | `Publication`, `reach-cancelled`, `reach-abort`, `reach-delivery-failure` | First interrupt before rendering can deliver 130. A second can abort without a report. A late interrupt preserves the outcome. A failed write changes ordinary process status to 5. The model assumes an indivisible publication result. |
| §3.4, candidates and exceptions | `TrustPolicy`, `reach-complete`, `reach-partial`, `TestDecisionProduct`, `TestTrustAndExpiry`, `TestPreviewBaselineAndDeadline` | Untrusted policy alone never waives a candidate. Trusted expiry beats active policy and an equal baseline. An exception still applies on its final UTC day. A matching baseline covers an equal severity after a preview graduates. Higher severity gates. |
| §3.5, order | `TestCoverageProduct`, `TestPreviewBaselineAndDeadline` | Reversing row order preserves completeness. Reversing active and expired matches preserves the deadline. Serialized report identity lies outside these checks. |

## Model boundary

[Outcome.tla](models/Outcome.tla) starts after an authenticated listing has
reserved two repositories for one target. The last page can still fail.
Each selected repository has two paths. A read reconciles zero, one or both.
Judgment can add an analysis gap independently of its finding. A finding
represents one of eight cases, including absence. In the deadline case, the
expired match competes with an active one and an equal baseline. The broader
Go matrix checks all combinations of suppression flags.

The worker observations can arrive in either order. The model permits
overlap with the last page and judgment, even if a given implementation
serializes those steps. The first interrupt blocks new reads and discovery.
A read already returned may still be judged. Rendering marks unfinished work
as failed and a pending listing as incomplete. The second interrupt can
preempt rendering. A late interrupt can interleave with publication.

The search uses one TLC worker with deadlock checking, a self-loop at each
terminal state, no symmetry reduction, no extra state constraints and no
fairness. There is no progress or latency claim. Each `reach-*` check requires
a trace to the named negative invariant. These are separate existential
checks, so disabling success, partial reads, interruption or write failures
must break a witness even if the remaining states satisfy safety.

## Correspondence with Go

| Model | Go boundary | Relationship |
| --- | --- | --- |
| `EndListing`, `Read`, `Judge` | [Target, Coverage, Finding](../internal/model/report.go) | Model inputs stand for settled counts, read status, missing paths, analysis and gaps. Upstream acquisition is assumed. |
| `Coverage`, `Disposition`, `Render` | [Complete and Decide](../internal/policy/decision.go), [Policy.Apply](../internal/policy/acceptance.go) | Ledger rows map to target and repository keys. Decisions precede filtering. An absent model finding contributes no gate. `Apply` binds source trust, date and baseline before calling `Decide`. |
| `Interrupt`, `AfterCutoff`, `Publish` | [Exit](../internal/policy/decision.go) | The report uses delivery failure set to false. Process status admits a write failure after rendering. The Go tests vary the flags supplied to the function. |

`TestCoverageProduct` pairs two targets, each with a distinct reserved
repository. Each contributes four discovery states, five read states, four
analysis states and independent missing-path and gap flags. The product
includes pending and inconsistent inputs. Both permutations of each pair
give 204,800 calls. `TestDecisionProduct` crosses four severities, four
thresholds, five baseline choices and five Boolean inputs for 2,560 calls.
The tests hold their own severity order, trust table and expected exit cases.

Checking only rows emitted by workers would miss a lost second row. Checking
only active matches would accept an expired deadline when both match.
Choosing status from findings alone would return 1 for an incomplete scan.
The boundary tests retain those counterexamples and their valid neighbors.

## Remaining assumptions

The model mapping is reviewed. Observations of the Go functions give no
refinement proof. Counts and stable identities must be supplied faithfully.
An upstream omission from both inventory and coverage, or an equal-count
substitution of a different unique key, needs separate source checks.

The model abstracts page, archive, hash and retry handling into the resulting
read status. It omits unbounded inventories, extraction, grading, clock skew,
the five-second drain budget, signal scheduling, OS writes, crash durability,
filters and serialization. INV-2 through INV-6 require separate application
tests. The checks trust TLC's state fingerprints, the JVM, Python, the
runner, Go and the selected module dependencies.
