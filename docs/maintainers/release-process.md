# Cut a release

The source preview is installable from a commit. A stable tag and the
publication workflow are separate operations. Both release switches start
unset. Neither routine pushes nor pull requests publish artifacts.

## Before a stable tag

1. Review the reference comparison by repository, file and rule, including
   severity changes. Resolve unexplained deltas. Keep private fixtures out of
   this repository. Run the synthetic parity suite and both manual cases.
2. Validate Azure Pipelines with a real job token scoped to one readable and
   one denied repository. Require usable evidence for the readable repository,
   a visible gap for the denied repository and exit 4. A workstation token
   cannot satisfy this check. Keep stable publication on hold until it passes.
3. Run `just verify` from a clean checkout. Inspect the law and control results
   and check that `CI required` succeeded on the exact main commit. Run
   `just snapshot` in a clean output directory. Review all six archives,
   checksums and SPDX documents. Test source installations outside the checkout.
4. Confirm maintainer approval for the version, tag, repository, package
   namespace and release identity. Protect release tags. Review the workflow
   and tool checksums before granting publication authority.

## Publish once

If using the release notes bot, enable `OSS_RELEASE_ENABLED` for the manual
notes workflow and review the proposed version. It skips release creation.
Disable the switch afterward. Confirm the repository permits that bot to
open a pull request before using it.

Create the approved `vX.Y.Z` tag at the reviewed main commit. Confirm no release
or image for this version exists. Enable `OSS_PUBLISH_ENABLED` only for the
approved window. Dispatch **Release** at that tag. It checks the main revision
and CI result, builds archives, signs checksums, publishes the image by digest
and creates the GitHub release. Disable the switch after the attempt.

If interrupted, inspect the run, tag, registry, release assets and attestations
before deciding how to recover. Never overwrite an existing version. Withdraw
a faulty version with an advisory and prepare a corrected version.

## Verify the published result

Check the Sigstore bundle for `checksums.txt` against GitHub's Actions OIDC
issuer and the exact release workflow identity at the approved tag. Verify
the archive hashes and image digest, then test the binaries outside the
checkout. Confirm version and commit, run Harbor, verify both terminal and
machine output and review the tap formula in its own repository. Record any
missing platform test in the release notes.

## Confirm Homebrew promotion

The [tap workflow](https://github.com/Excoriate/homebrew-tap/actions/workflows/lockjaw.yml)
checks for a newer stable release every six hours and accepts manual runs.
It checks provenance for four macOS and Linux archives against this repository,
the release workflow, tag, commit, asset name and digest. It exercises the
proposed formula on macOS and Linux before updating the tap. Only the tap
workflow needs write access to that repository. Inspect its run and test the
installed version before announcing availability.

## List the action

The root `action.yml` is the same composite action used by CI. Before listing
it, verify the name is available and test a workflow pinned to the final
commit from a separate consumer. A maintainer can then review the
[Marketplace requirements](https://docs.github.com/en/actions/how-tos/create-and-publish-actions/publish-in-github-marketplace),
accept the terms and select the listing when editing the approved release.
Publishing an archive alone does not list the action.
