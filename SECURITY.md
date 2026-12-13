# Report a security issue

Use [GitHub private vulnerability reporting](https://github.com/Excoriate/lockjaw/security/advisories/new).
If the form is unavailable, use the maintainer's [GitHub profile](https://github.com/Excoriate)
to request a private channel without disclosing details.

Include the Lockjaw version, operating system, expected outcome and a minimal
synthetic reproduction. Examples include an unexpected credential destination,
a file written outside the requested location or a report that hides a failed
read. Never include a token, cache, confidential report or employer source.

The current preview receives fixes on `main`. There are no supported stable
release lines yet. Maintainers confirm the impact, review a regression test
and coordinate disclosure with the reporter.

## Running safely

- Give the scanner read access only to the intended projects. Use a separate
  credential for each platform. Keep host overrides under your control.
- Review files passed to `--config` and `--baseline`. Leave repository
  suppressions untrusted on pull requests.
- Treat the cache as source code and reports as internal documents. They
  can contain repository names, paths, dependency identifiers and revisions.
  Keep them out of public issues, workflow logs and shared artifact stores.
- A date match or loose version flags a review decision. Investigate actual
  incidents with the provider and your incident response team.

See [maintainer controls](docs/maintainers/security.md) for the trust boundaries.
