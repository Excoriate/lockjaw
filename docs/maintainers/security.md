# Maintain the security boundary

Review changes to the following boundaries before merging.

| Boundary | Invariant to check |
| --- | --- |
| Repository input | Read regular files under the selected root. Never execute repository scripts, tools or hooks. |
| Remote credentials | Bind requests to the configured HTTPS API. Reject unexpected redirects and strip authorization on the public archive handoff. |
| Evidence | A delayed or failed read cannot be replaced by an old decision. Verify cached content and reserve a row for every selected repository. |
| Reports | Escape untrusted strings for each format, preserve the original gate and reject dangerous output destinations. |
| Browser | Require explicit user action. Derive public HTTPS links from the repository and scanned revision. Validate the actual HTML destination before opening it. |
| Pull requests | Keep permissions read-only. Do not expose release secrets or run untrusted code under a privileged event. |

Keep `CI required` on protected `main`. Review Dependabot changes to actions by
commit and version. Check workflow token defaults, vulnerability alerts, secret
scanning, push protection and private reporting in repository settings after
an ownership or visibility change. Keep release switches unset outside an
authorized release. [Release procedure](release-process.md)

For a private report, use a synthetic fixture to confirm the issue. Assess
whether any token or report crossed a trust boundary. Coordinate credential
revocation with the owner if needed. Record affected revisions, mitigation
and a regression test before publishing an advisory.
