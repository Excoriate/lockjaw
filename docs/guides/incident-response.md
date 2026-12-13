# Review a HashiCorp advisory

Read the dated [HCSEC-2026-64 bulletin](https://discuss.hashicorp.com/t/78844)
and any direct notice you received. HashiCorp's December 11 update described
unauthorized access affecting a subset of HCP Terraform customers. A mutable
image, an HCP reference or a matching release date alone cannot establish
compromise.

## Start with coverage

1. Save a full JSON scan using [an inventory you control](getting-started.md#check-what-was-read).
2. Open the JSON with `lockjaw view` and press **c**. Resolve unreadable
   repositories and follow missing references. Keep the original evidence.
3. Group by rule with **g**. Search for `LJ-HCP-001` to find possible hosted
   usage. Confirm workspace identity, run history, notifications and audit
   records through your incident process.
4. Trace each upgrade or mutable download to the pipeline and directory
   that consumes it. Compare the selected revision with the actual run log
   and artifact provenance. Prioritize jobs with deployment permissions.

## Review a date range

If your response team selects December 4 through 8 UTC for review, the command is

```sh
lockjaw scan . --compromise-window hashicorp:2026-12-04..2026-12-08 -f json -o dates.json
```

The option includes both days and opts into network requests for public release
metadata. It checks supported selections, including a locked provider and the
highest currently matching stable version of a loose constraint. A date match
is a lead for review. Today's registry cannot reconstruct what a runner chose
in the past. Missing dates and unresolved lookups require follow-up.

## Change and recheck

Commit the reviewed provider lock for each working root. Separate upgrades
from deployment and run normal initialization with `-lockfile=readonly`.
Pin external actions to reviewed commits and images to verified digests.
Review installers and download verification before changing a version. Run
the same audit again and compare both the findings and coverage.

## Where static analysis stops

Lockjaw inspects references in source. It does not inspect image layers,
remote Terraform state, service-side variable values or actual runner traffic.
Arbitrary shell control flow, generated files, custom installers, expanded
matrices and inherited update presets may hide behavior. Some unsupported
expressions produce explicit gaps. A complete report applies only to the
selected files and supported rules. Use `lockjaw rules --gaps` for a short
reminder.
