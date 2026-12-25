# ECLIPSE Linux r8q EFI-Stub Build Orchestrator

This private repository contains only the manual GitHub Actions workflow and the verified Linux configuration used to request an ECLIPSE Phase 3.5 build. It does not contain or mirror the Linux source tree.

## Build inputs

- Source: `https://gitlab.com/vanadium-oss/sm8250/mainline/linux.git`
- Exact source commit: `41f3d5e9c3a99c9f7c3ec6e72e0df3449c798709`
- Config: `config/r8q-efi.config`
- Config SHA-256: `a3f49fbd3593b6bc8ef60a080e239baa9de1ad0ce0b80e55aca84e1881b0c0a7`

The workflow is manually triggered using `workflow_dispatch` and rejects every ref except `refs/heads/main` before checkout. It fetches only the exact Linux commit, verifies the checked-out SHA and config digest, resolves configuration, checks EFI-stub symbols, checks runner disk space, and builds only the ARM64 `Image` target with the AArch64 cross compiler.

The uploaded artifact includes the Image, original config, resolved output config, build log, and PE/COFF inspection report. The inspection verifies ARM64 Image magic, PE signature, AArch64 COFF machine type, PE32+ format, EFI application subsystem, an entry point inside an executable section, section table bounds, and section raw-data bounds. It reports each section's virtual address, raw offset, and characteristics.

A successful build and static header inspection establish artifact format only. They do not establish handset acceptance, FDT selection, or successful EFI handoff. This repository does not push to GitLab and contains no source checkout or credentials.

## Signed Image provenance

After mandatory manifest verification and artifact preflight pass, the workflow can create a custom in-toto predicate and ask the pinned `actions/attest` action to sign the final `arch/arm64/boot/Image`. The attestation subject is the Image file itself, so GitHub computes and signs the subject SHA-256. The predicate records the orchestrator repository, pinned Linux source repository and commit, workflow path/ref/SHA, run ID/attempt/event/ref, input config digest, and Image digest. A returned bundle is copied only after it is confirmed to exist and be non-empty, then checked with the local verifier before status becomes `verified`.

The workflow writes `attestation-status.json` with exactly one status: `verified`, `unavailable`, or `failed`. The repository variable `ECLIPSE_ATTESTATION_MODE` defaults to `unavailable`, with the observed user-owned private repository limitation as the reason. Set it to `github` only when the repository plan supports GitHub Artifact Attestations. An attempted signing failure or failed bundle verification is `failed`; it does not silently become `unavailable`.

When status is `verified`, the `...-attested-...` artifact contains the Image, verified manifest, predicate, non-empty bundle, local verification output, build inputs/logs, and status file. When status is `unavailable` or `failed`, the `...-integrity-only-...` artifact contains the Image and verified manifest with build inputs/logs and status file, but omits the predicate and bundle. That artifact provides integrity evidence through the manifest verifier and hashes only; it is not authenticated provenance. If manifest verification fails, neither complete artifact path runs; only diagnostics are uploaded and status is `failed`.

The existing verifier’s external trusted workflow SHA remains required for consumer provenance verification. The workflow’s local `verified` status records that GitHub CLI checked the returned bundle signature, certificate identity, workflow digest, predicate, and Image subject; consumers must still apply their independently configured trust anchor before claiming authenticated provenance. The `github`/`unavailable` backend switch leaves room for a future explicitly implemented external signer; unrecognized modes fail.

The job grants only `contents: read`, `id-token: write`, and `attestations: write`. GitHub-hosted artifact attestations require a supported GitHub plan: public repositories are supported on current plans; private/internal repositories require GitHub Enterprise Cloud. The repository must have Actions enabled, the runner needs outbound access to GitHub and the Sigstore signing services, and consumers need a recent GitHub CLI with `gh attestation verify`. `artifact-metadata: write` is not needed because this workflow does not create an OCI storage record.

Online verification requires the trusted workflow commit SHA from an independent protected change-control source. Do not copy it from the bundle, predicate, build manifest, or workflow output. Example:

```sh
python3 scripts/verify-image-attestation.py \
  --trusted-workflow-sha <reviewed-full-workflow-commit-sha> \
  /path/to/arch/arm64/boot/Image
```

The script has no fallback when the SHA is missing. It asks GitHub CLI to verify the signature, repository, exact workflow path, exact certificate identity for `refs/heads/main`, expected OIDC issuer, predicate type, and signer workflow digest. It then checks the verified statement's Image digest and all policy claims, including schema, workflow ref/SHA, invocation ref/event, and Image path/size. A normal manifest verification is not an attestation verification and cannot report provenance authenticity.


For offline verification, pass the packaged bundle and the same independently supplied workflow SHA to the script with `--bundle /path/to/image-attestation.bundle.json`. GitHub CLI still validates the signature against its trust roots and the script applies the same policy. Offline verification cannot confirm the current GitHub repository-to-attestation association or detect repository renames/reassignment.

### Workflow trust-anchor rotation

The approved workflow ref is fixed to `refs/heads/main`; the approved workflow revision is supplied to the verifier as a required external SHA. Keep that SHA in a consumer-controlled protected policy/configuration channel separate from this workflow and the downloaded artifact. For a legitimate workflow update:

1. Review and merge the workflow change through the protected `main` branch process.
2. Independently obtain the resulting full workflow commit SHA from the trusted repository control plane and inspect that commit under the normal review process.
3. Update the consumer-controlled verifier invocation/configuration to the newly approved SHA only after that review.
4. Until the external trust anchor is rotated, attestations from the new revision fail verification. The workflow cannot update or authorize its own trust anchor.

External action refs are immutable commit pins in the workflow and environment fingerprint policy. The pin inventory is: `actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683`, `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6`, and `actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02`. This phase made no remote calls, so the checkout and upload-artifact SHA-to-upstream-release mappings were not independently re-fetched or verified here; verify them against their upstream repositories before treating this inventory as reviewed.

## Claim boundaries

- **Structural validity:** the existing manifest verifier checks the packaged files and ARM64 EFI Image structure.
- **Integrity:** SHA-256 comparisons detect changes relative to the manifest and signed attestation subject.
- **Provenance authenticity:** established only when GitHub CLI independently verifies the signature/certificate and the verifier script enforces signer and predicate policy. No attestation is present for this checkout because no workflow was run.
- **Reproducibility:** not established by a single build or attestation. The environment and deterministic metadata are recorded, but an independent rebuild and byte-for-byte comparison are still needed.

