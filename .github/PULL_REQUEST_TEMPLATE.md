<!-- SPDX-License-Identifier: MIT -->
## Summary

- **Goal:** `<concise description of what changed and why>`
- **Scope:** `<files/modules changed>`
- **Rollback Plan:** `<git revert -m 1 <merge-sha> (or git revert <squash-sha>)>`

---

## Verification Matrix (`pass` / `fail` / `not verified`)

| Check | Status | Evidence / Notes |
| :--- | :---: | :--- |
| **Governance & Buy-before-Build (`npm run validate`)** | `not verified` | `<exit code / output>` |
| **DMN Markdown Mirrors (`npm run render-dmn-md:check`)** | `not verified` | `<exit code / output>` |
| **Unit & Contract Tests (`npm test`)** | `not verified` | `<pass/fail counts>` |
| **OMG XSD / Operaton / Apache KIE / DES & r4pm CI** | `not verified` | `<CI workflow run>` |
| **SPDX & Security Hygiene** (MIT/Apache-2.0/BSD/ISC only, 0 secrets, 0 PII) | `not verified` | `<verified / notes>` |

---

## Pre-Merge Checklist

- [ ] Opened from a clean feature/agent branch (no direct push to `main`).
- [ ] All modified/created files follow MIT license & SPDX allowlist (no GPL/AGPL/SSPL).
- [ ] Zero plaintext secrets, private paths, or unverified claims introduced.
- [ ] Rollback command is explicit and executable.
