# ECLIPSE Linux r8q EFI-Stub Build Orchestrator

This private repository contains only the manual GitHub Actions workflow and the verified Linux configuration used to request an ECLIPSE Phase 3.5 build. It does not contain or mirror the Linux source tree.

## Build inputs

- Source: `https://gitlab.com/vanadium-oss/sm8250/mainline/linux.git`
- Exact source commit: `41f3d5e9c3a99c9f7c3ec6e72e0df3449c798709`
- Config: `config/r8q-efi.config`
- Config SHA-256: `a3f49fbd3593b6bc8ef60a080e239baa9de1ad0ce0b80e55aca84e1881b0c0a7`

The workflow is manually triggered using `workflow_dispatch`. It fetches only the exact commit, verifies the checked-out SHA and config digest, resolves configuration, checks EFI-stub symbols, checks runner disk space, and builds only the ARM64 `Image` target with the AArch64 cross compiler.

The uploaded artifact includes the Image, original config, resolved output config, build log, and PE/COFF inspection report. The inspection verifies ARM64 Image magic, PE signature, AArch64 COFF machine type, PE32+ format, EFI application subsystem, an entry point inside an executable section, section table bounds, and section raw-data bounds. It reports each section's virtual address, raw offset, and characteristics.

A successful build and static header inspection establish artifact format only. They do not establish handset acceptance, FDT selection, or successful EFI handoff. This repository does not push to GitLab and contains no source checkout or credentials.

