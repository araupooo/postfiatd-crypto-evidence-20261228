# postfiatd key types and signing

Technical notes and a synthetic model of the two key types in postfiatd at
pinned commit `0085a1ff885d6a446369cf73a4430f75af22be55`: secp256k1 (33-byte compressed public keys,
SHA512-Half message hashing, RFC 6979 ECDSA, DER canonicality policy) and
ed25519 (`0xED`-prefixed public keys, raw-message signing, S-range
canonicality gate), plus deterministic seed derivation for both
(SHA512-Half root/tweak family derivation for secp256k1, SHA512-Half seed
hash for ed25519).

Contents:

- `evidence/2026-12-27-crypto/REPORT.md` — mechanism walk-through with
  `file:line` citations into the pinned upstream tree, plus observations
  (prefix-only type discrimination, digest-signing asymmetry, root vs
  ordinal-0 secret split).
- `evidence/2026-12-27-crypto/harness/model.py` — standard-library-only
  synthetic model, 58 cases. It does not execute postfiatd and uses no real
  keys or secrets.
- `evidence/2026-12-27-crypto/logs/` — unedited harness output
  (`harness.log`, `harness.json`). Result: passed 58/58, SHA-256 digest
  `f80270b12038250dbb85ad6ff9ad79d0b121ee4bbdc6ab9a3ff0280b7180c29f`.
- `evidence/2026-12-27-crypto/scripts/verify-upstream-pin.sh` — verifies
  5 cited upstream files by SHA-256 and 42 anchor lines against
  a checkout of the pinned commit. Invoke via `bash` (a web upload may drop
  the executable bit):
  `bash evidence/2026-12-27-crypto/scripts/verify-upstream-pin.sh <upstream-dir>`
- `evidence/2026-12-27-crypto/MANIFEST.sha256` — digests of the 7 other
  evidence files; `sha256sum -c MANIFEST.sha256` inside that directory.
- `evidence/2026-12-27-crypto/clean-clone-transcript.txt` — clean-copy
  rerun record with byte-identical output.
- `ci-evidence.md` — local verification record and hosted-CI status.
