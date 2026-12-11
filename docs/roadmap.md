# Next compatibility questions

The next release should make a specific integration decision easier to reproduce. Ideas below are proposed work, not implemented capabilities or release-date promises.

| Priority | Question | Evidence needed for completion |
| --- | --- | --- |
| 1 | Can another developer reproduce the pinned profiles on Linux and macOS? | Clean checkout instructions, exact tool versions, full status/reason matrix, CI evidence |
| 2 | What changes in another JWT consumer? | An independent consumer adapter with the same fresh fixtures, positive controls and reason-specific rejection checks |
| 3 | What changes when using a different Spring/Nimbus version? | Explicit version matrix, lockfiles, observed behavior; no silent dependency overrides |
| 4 | How should an application adopt AKP JWKS and key rotation? | A separate design and conformance tests covering trust, key selection, overlap and revocation |

Small contributions: clarify an installation error, add a missing rejection regression, improve keyboard/screen-reader access, or document a reproducible platform result. Check existing issues before opening a new proposal. Changes to key trust or protocol scope should start with a short design discussion.
