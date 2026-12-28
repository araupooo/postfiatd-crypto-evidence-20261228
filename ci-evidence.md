# CI evidence

## Local record (2026-12-27)

- Harness: `python3 evidence/2026-12-27-crypto/harness/model.py
  evidence/2026-12-27-crypto/logs/harness.json` — passed 58/58, exit 0.
  Full digest (SHA-256): `f80270b12038250dbb85ad6ff9ad79d0b121ee4bbdc6ab9a3ff0280b7180c29f`.
  Unedited output: `evidence/2026-12-27-crypto/logs/harness.log` and
  `logs/harness.json`. Synthetic model; does not execute postfiatd; no
  real keys or secrets.
- Upstream pin: `bash
  evidence/2026-12-27-crypto/scripts/verify-upstream-pin.sh
  <pinned-upstream-checkout>` against commit `0085a1ff885d6a446369cf73a4430f75af22be55` — all 5 file
  digests OK and 42 anchor lines OK, exit 0
  (`PIN VERIFICATION PASSED`). Invoked via `bash` because a web upload may
  drop the executable bit.
- Manifest: `sha256sum -c MANIFEST.sha256` in
  `evidence/2026-12-27-crypto` — all 7 files OK, exit 0, in the working
  tree and in a clean copy.
- Tamper: one byte appended to a copy of `REPORT.md`; `sha256sum -c
  MANIFEST.sha256` reported `REPORT.md: FAILED` and exited 1, as required.
- Clean copy: `diff -r` against the pack was empty (byte-identical), the
  harness reran with exit 0 and output byte-identical to the recorded
  logs, and the manifest check passed (see
  `evidence/2026-12-27-crypto/clean-clone-transcript.txt`).
- Workflow YAML parses cleanly locally; hosted execution is still pending
  (placeholder below). In hosted CI the pin step runs the script via
  `bash` with `UPSTREAM_DIR` taken from repository variables; with no
  upstream checkout supplied the script prints `PIN-SKIP` and exits 0, so
  hosted pin verification requires that variable to point at a checkout
  of the pinned commit.

## Hosted CI

Placeholder: hosted workflow runs (`.github/workflows/ci.yml`,
`.github/workflows/tamper-abort.yml`) have not been executed yet; no
hosted run URL or status is claimed here. The workflows rerun the harness
with byte-identical output and full-digest assertions, check the
manifest, verify tamper detection, invoke the upstream pin script via
`bash`, and rerun from a clean copy.
