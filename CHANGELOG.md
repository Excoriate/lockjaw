# Changelog

## v0.1.0-action.2 · 2026-12-13

- Let a pull request check its own workflow offline. A step pinned to a full
  commit SHA is marked `pin-only`. Its implementation remains unverified.
- Show offline pin counts in terminal, brief, HTML and SARIF reports.
  Explain what a matching declaration can prove in `consumers`.
- Verify that paging, hidden findings and missing inputs cannot turn
  insufficient caller evidence into a match or a confirmed fix.
- Check the source revision of every preview binary and run the downloaded
  CLI on Linux, macOS and Windows for AMD64 and ARM64.

## [v0.1.0-action.1](https://github.com/Excoriate/lockjaw/releases/tag/v0.1.0-action.1) · 2026-12-13

The first [GitHub Marketplace Action](https://github.com/marketplace/actions/lockjaw-terraform-pin-audit)
is a prerelease. It checks a pull request with read access to the checkout.
The CLI is available as a preview through Homebrew, Go and the shell installer.

### Included in the preview

- Refuse comparisons across different gates, baselines or trusted exceptions. Keep repositories without
  supported files out of verified fixes.
- Infer possible local-state roots from provider blocks, variable files,
  state files and their backups.
  Report a gap for missing init directories. Grade short Azure template
  versions as unqualified refs.
- Preserve named reports by default. Pass `--force` to replace one. Infer
  formats from filenames and show locations in newly recorded baselines.
- Keep the selected row when resizing. Open coverage on gaps and failures,
  show rule IDs in narrow lists and offer arrow keys for changing pane widths.
- Add Bash, Zsh, Fish and PowerShell completions and typo suggestions.
- Detect empty checkouts with `--require-inputs`. The Action enables this by default.
  The CLI rejects combining it with `--allow-partial`.
- Match fingerprints by prefix starting at eight characters. Reject invalid
  expected refs and explain how to fix an empty policy file.
- Reject invalid local roots before accepting partial coverage. Surface
  unbound Azure templates and distinguish staging assumptions from reads.
- Separate application and pipeline images. Retain the module ref, consumed
  template location and missing inputs behind a grade.
- Group fixes and shared dependencies, page through brief JSON, export only
  finding rows and inspect the original gate alongside selection counts.
- Include rule descriptions in SARIF and list possible grades in the catalog.
- Check direct consumers against a ref and roster, compare full scans,
  draft Markdown tickets and preview lock commands without running them.
- Distinguish an observed caller mismatch from incomplete coverage. Compare
  Azure resource defaults and accept case variations in remote caller names.
- Page through proposed fixes, group provider changes by root and assign a
  review team per repository. Limit lock suggestions to requested platforms.
- Gate Terraform or hygiene findings with `--gate-scope`. View filters
  preserve the original gate.
- Require a reviewed commit in `LOCKJAW_REF` for the shell installer.
- Scan local directories and repositories in GitHub and Azure DevOps.
- Follow supported Terraform dependencies, CI templates and image references
  to the jobs that use them. Report missing evidence alongside findings.
- Resize terminal panes, filter gate failures and open a repository or
  the file at the scanned revision. Export compact text, JSON, YAML,
  Markdown, HTML, SARIF, CSV or TSV. Reopen JSON without network access.
- Reuse existing Azure DevOps and GitHub token variables. Run the
  composite Action in a workflow or install the bundled agent skills.
- Compare a scan with an accepted baseline or a release date interval.
- Check outcome precedence and coverage with a finite model and Go tests.
