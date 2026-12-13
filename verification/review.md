# What a saved report can establish

The [Action guide](../docs/guides/github-action.md) defines the checkout
boundary. [Verify callers](../docs/guides/getting-started.md#verify-callers-before-a-rollout)
defines which claims a review can support. The review checks keep the
decision for a scan separate from the answer to a rollout question.

| Observation | Allowed | Forbidden |
| --- | --- | --- |
| Local step at a full SHA | The caller passes with a pin-only row when nothing else fails | Claiming the Action was read or its commit verified |
| Empty required checkout, mutable step, absent local action or external workflow | A visible gap and exit 4 | An empty success |
| Selected rows hide every gate | Empty selection with the original summary and inventory | Clearing the gate or losing a caller |
| Two references, one conflicting | A mismatch on every page, even when the other row is uncertain | Reporting success from the first page |
| All references agree, one is pin-only, skipped or unread | Unknown | Matched |
| Repositories compared across scans | Fixed only with matching policy and positive evidence for the same target and repository | Counting a missing input, changed scope or skipped repository as a fix |

## Finite model

[Review.tla](models/Review.tla) folds two independent caller slots in either
order. Each slot is absent, verified, declared only, unresolved, redacted
or conflicting. Discovery gaps, skipped repositories, roster disagreement,
the displayed page and the original scan status vary independently. A page
can be empty. It must not affect the result. The model checks the folded
answer against sets derived directly from the original slots. It checks the
exit separately. An interrupted or unauthenticated scan keeps its status.
An observed contradiction settles the assertion even with missing evidence.
A positive answer requires an observed caller and sufficient evidence.

The witness reaches a positive answer on an empty page with a verified
caller elsewhere. Disabling verified inputs must make the witness unreachable.
The model starts with saved evidence. It assumes correct caller identity
and ref normalization. It makes no claim about remote permissions, network
completion, scheduler fairness or a bound beyond two slots.

## Implementation checks

The [Go checks](review/review_test.go) call the working tree reader, filter,
report renderers, caller query and comparison functions. The caller test
crosses the model's input classes with the first, second and empty pages.
It checks the source line and next offset on every page, preserves the full
pin count and checks disclosure in SARIF, HTML and human-readable summaries.
The implementation orders rows before paging and can return fewer than
two. Redacted rows are counted separately. The model abstracts the sort
and represents a roster mismatch by a Boolean. The Go checks also exercise
fork selection, Azure defaults, skipped inputs, version changes and hidden
gates. Those checks use synthetic files and records. They do not prove a
refinement from Go to TLA+ or verify every renderer or dependency.

The process tests exercise the guide through the Action's shell steps.
The hosted consumer checks the immutable revision. Browser layout, terminal
input, authentication and package installation need their own checks.
