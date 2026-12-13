# Contribute to Lockjaw

A useful bug report starts with a small repository someone else can build.
Replace real names, paths, account IDs and version history with synthetic data.
For a security issue, [report privately](SECURITY.md).

## Change a rule

1. Show two inputs that differ in one fact. For example, put the same init
   command in two directories and commit a lock for just one.
2. Assert the rule ID, location, severity, exposure and coverage on both inputs.
   A missing file and a file that could not be read need different outcomes.
3. Keep extraction separate from judgment. A new source of evidence belongs
   in `internal/extract`. A change to how evidence is graded belongs in
   `internal/rules`. Never reuse a retired rule ID.
4. Include a fix the person who owns the repository can act on. Update the
   title, catalog, tests and relevant guide in the same change.

## Send a patch

Use the [local development guide](docs/guides/local-development.md). Run
`just verify` and include the result and any untested platforms in your pull
request. Separate unrelated changes. Describe the behavior a reviewer can
observe before and after the patch. Use a short title such as
`fix(scan): preserve coverage when a referenced file is missing`.

Keep tests offline and deterministic. Use fake services to check pagination,
timeouts and permissions. Never add corporate fixtures, caches or scan reports.
For changes to outcome policy, read the [formal correspondence](verification/correspondence.md)
before changing the implementation. Explain any change in the law separately
from a correction to the code.
