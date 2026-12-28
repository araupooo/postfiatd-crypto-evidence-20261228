# Index

- `REPORT.md` — key types, derivation, signing and verification paths with
  pinned `file:line` citations (commit `0085a1ff885d6a446369cf73a4430f75af22be55`).
- `harness/model.py` — standard-library synthetic model, 58 cases; does not
  execute postfiatd, no real keys/secrets.
- `logs/harness.log`, `logs/harness.json` — unedited harness output;
  passed 58/58, digest `f80270b12038250dbb85ad6ff9ad79d0b121ee4bbdc6ab9a3ff0280b7180c29f`.
- `scripts/verify-upstream-pin.sh` — 5 upstream file digests and
  42 anchor lines; invoke via `bash <script> <upstream-dir>`.
- `clean-clone-transcript.txt` — clean-copy rerun, byte-identical output,
  manifest and tamper record.
- `MANIFEST.sha256` — digests of the 7 other files in this directory;
  verify with `sha256sum -c MANIFEST.sha256`.
