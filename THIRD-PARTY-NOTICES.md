# Third-party notices

## Repository code — MPL-2.0

`tools/`, `docs/`, `evidence/`, `Makefile` and the READMEs are Copyright (c)
2026 UNNUM-769c88155844 research contributors, licensed under MPL-2.0 (`LICENSE`,
`NOTICE`, `LICENSES/MPL-2.0.txt`).

## Linux kernel source excerpts — GPL-2.0-only

`docs/` quote small excerpts of Linux kernel source (6.18.21) for
vulnerability analysis.  The kernel source is licensed under GPL-2.0-only
(`LICENSES/GPL-2.0-only.txt`); the excerpts are not incorporated into the
buildable code of this repository.

## Device data (not code)

- `device/pyb110-g5489049/config` and `device/pyb110-g5489049/ksyms.txt` are
  the build configuration and link-time symbol table of the target device
  kernel, recorded for offline verification.

## External research (not bundled)

- `AwesomeHyper/CVE-2026-143222`, `AwesomeHyper/CVE-2026-53362`,
  `AwesomeHyper/UNNUM-0211c538cc7b`, `AwesomeHyper/CVE-2026-99163` and
  `AwesomeHyper/CVE-2026-72402` are referenced as related work on the same
  device kernel (leak primitives and write-window research used by the full
  chain); no implementation from them is bundled here.
