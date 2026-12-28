# postfiatd key types and signing

Pinned upstream commit: `0085a1ff885d6a446369cf73a4430f75af22be55`. All citations are `file:line` into that
tree, verified by `scripts/verify-upstream-pin.sh` (5 file digests,
42 anchor lines; invoke via `bash`). The accompanying harness is a
standard-library synthetic model of the control flow below: it does not
execute postfiatd, performs no real secp256k1/ed25519 cryptography, and uses
no real keys or secrets. Result: passed 58/58, SHA-256 digest `f80270b12038250dbb85ad6ff9ad79d0b121ee4bbdc6ab9a3ff0280b7180c29f`
(unedited output in `logs/harness.log` / `logs/harness.json`).

## Key types and encodings

- Exactly two key types exist: `KeyType::secp256k1 = 0` and
  `KeyType::ed25519 = 1` (`include/xrpl/protocol/KeyType.h:28-31`).
  `keyTypeFromString` accepts only the literal strings `"secp256k1"` /
  `"ed25519"` and returns `std::nullopt` otherwise (lines 33-43);
  `to_string` returns `"INVALID"` for any other value (lines 46-56).
- Both public keys are 33 bytes (`include/xrpl/protocol/PublicKey.h:65`):
  secp256k1 is a compressed point with lead byte `0x02`/`0x03` (lines 52-54),
  ed25519 is a `0xED` prefix byte followed by 32 key bytes (lines 56-58).
  Secret keys are a fixed 32-byte buffer
  (`include/xrpl/protocol/SecretKey.h:40`), erased on destruction
  (`src/libxrpl/protocol/SecretKey.cpp:51-55`), with `operator<<`
  deliberately omitted to avoid accidental exposure (SecretKey.h:67-73).
- `publicKeyType` discriminates purely on length 33 plus first byte:
  `0xED` -> ed25519, `0x02`/`0x03` -> secp256k1, anything else (including
  other lengths) -> `std::nullopt`
  (`src/libxrpl/protocol/PublicKey.cpp:224-237`). The `PublicKey`
  constructor rejects undersized slices and invalid types (lines 193-203),
  and Base58 parsing rejects keys whose type is `nullopt` (lines 53-62).
  Note the asymmetry: an ed25519 key is never validated as a curve point at
  this layer, only prefix-checked.

## Key derivation

- `randomSecretKey` fills 32 bytes from `crypto_prng()` and erases the
  staging buffer (`src/libxrpl/protocol/SecretKey.cpp:299-306`);
  `randomKeyPair` pairs it with `derivePublicKey` for either type
  (lines 386-390). Random secp256k1 scalars are not range-checked here;
  validity is enforced downstream when the public key is created.
- Deterministic ed25519: `generateSecretKey` is `sha512Half_s(seed)`
  (lines 309-317) — the first 32 bytes of SHA-512 of the 16-byte seed.
- Deterministic secp256k1 root: `deriveDeterministicRootKey` hashes
  `seed || seq32be` with SHA512-Half for `seq` in `[0,128)` and takes the
  first candidate passing `secp256k1_ec_seckey_verify` (lines 86-118);
  exhaustion throws. The counter is big-endian at offset 16 of a 20-byte
  buffer (lines 82-107).
- Family derivation (`Generator`, lines 120-224): the root's compressed
  public key (33 bytes) plus big-endian `seq` and retry `subseq` counters
  (41-byte buffer, offsets 33 and 37) are SHA512-Half hashed into a tweak
  (lines 145-176); the nth secret is `root + tweak` via
  `secp256k1_ec_seckey_tweak_add` (lines 206-224). This custom scheme
  predates BIP-32/BIP-44 and is explicitly not required for validity
  (lines 120-137). `generateKeyPair(secp256k1, seed)` returns ordinal 0 of
  the generator, **not** the root key itself (lines 369-383), while
  `generateSecretKey(secp256k1, seed)` returns the root (lines 319-325) —
  so the two entry points yield different secret keys for the same seed.
  For ed25519 (and the `default:` arm) `generateKeyPair` is simply
  `generateSecretKey` + `derivePublicKey` (lines 377-382).
- `derivePublicKey` (lines 331-366): secp256k1 via
  `secp256k1_ec_pubkey_create` + compressed serialization (33 bytes);
  ed25519 via `ed25519_publickey` written after a `0xED` prefix byte
  (lines 357-362). Unknown types raise `LogicError`.

## Signing

- `signDigest` is secp256k1-only: an ed25519 (or invalid) public key raises
  `LogicError` (lines 230-233), because Ed25519 security depends partly on
  its internal message hashing (`include/xrpl/protocol/SecretKey.h:153-157`).
  Signing uses `secp256k1_ecdsa_sign` with the RFC 6979 deterministic nonce
  function and DER serialization into a 72-byte buffer (lines 236-253).
- `sign` dispatches on `publicKeyType` (lines 256-297): ed25519 signs the
  raw message with `ed25519_sign`, passing `pk.data()+1` to strip the
  prefix, producing a fixed 64-byte signature (lines 263-268); secp256k1
  first hashes the message with SHA512-Half, then signs the digest exactly
  as `signDigest` (lines 269-292). Invalid type raises `LogicError`.

## Signature verification

- `verify` (PublicKey.cpp:289-318) dispatches on `publicKeyType`; unknown
  type returns `false` (not an exception). secp256k1 verifies
  `sha512Half(message)` via `verifyDigest`; ed25519 first requires
  `ed25519Canonical(sig)`, then `ed25519_sign_open` over the raw message
  with the prefix stripped (`publicKey.data()+1`, lines 302-315).
- `verifyDigest` (lines 239-287) is secp256k1-only (LogicError otherwise)
  and gates on `ecdsaCanonicality` before any curve math: non-canonical
  DER returns `false`, and `mustBeFullyCanonical` additionally rejects
  high-S signatures. A merely-canonical (high-S) signature is normalized
  with `secp256k1_ecdsa_signature_normalize` before
  `secp256k1_ecdsa_verify`, so both S and G-S forms verify unless full
  canonicality is demanded (lines 269-286).
- `ecdsaCanonicality` (lines 117-170) enforces DER shape: total length
  8-72, `0x30` header with exact length byte, two `0x02` parts of 1-33
  bytes, no negative or zero-padded integers (`sigPart`, lines 68-92),
  and R,S strictly below the curve order G; S <= G-S is
  `fullyCanonical`, otherwise `canonical`.
- `ed25519Canonical` (lines 171-190) requires exactly 64 bytes and the
  second half (S, byte-reversed to big-endian) strictly below the Ed25519
  subgroup order; this is the malleability gate, applied before
  `ed25519_sign_open`.

## Observations

- Type discrimination is prefix-only: any 33-byte blob starting `0xED` is
  an ed25519 key and any starting `0x02`/`0x03` is secp256k1, so malformed
  points surface only at sign/verify time (`secp256k1_ec_pubkey_parse`
  failure returns `false`, lines 254-260), not at construction.
- The digest-signing asymmetry is deliberate and enforced on both sides:
  `signDigest`/`verifyDigest` raise on ed25519 rather than returning an
  error value, while `verify` returns `false` for unknown types.
- Same-seed secp256k1 secrets differ by entry point (root vs ordinal-0
  tweaked key, above); ed25519 has no such split.
- Canonicality policy is caller-selected for ECDSA (`mustBeFullyCanonical`)
  but unconditional for Ed25519 S-range checking.
- Both derivation retry loops cap at 128 attempts and erase staging buffers
  on success; the tweak/root buffers are erased, as are `Generator`'s root
  and generator bytes on destruction (lines 198-202).
