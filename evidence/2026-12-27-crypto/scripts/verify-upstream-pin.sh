#!/bin/sh
# Verify cited upstream files against the pinned commit
# 0085a1ff885d6a446369cf73a4430f75af22be55 by SHA-256 digest and anchor line.
# Usage: bash verify-upstream-pin.sh <upstream-checkout-dir>
# Invoke via bash/sh explicitly: a web upload may drop the executable bit.
set -eu
UP="${1:-${UPSTREAM_DIR:-}}"
if [ -z "$UP" ] || [ ! -d "$UP" ]; then
    echo "PIN-SKIP: no upstream checkout supplied (arg or UPSTREAM_DIR)"
    exit 0
fi
cd "$UP"
sha256sum -c - <<'EOF'
aca748df9ecac78751e03f5076e09f918a01a47a24358cd19b9ffcbcabb59069  include/xrpl/protocol/KeyType.h
73a042954b240c82bd5c98d5ffdfd0c112f96ec5dbb1740ff295f2845e3e422e  include/xrpl/protocol/PublicKey.h
8a82326112c2bf52cbdf135cdb46de0bf3493fbc0a080fe9523ee4f803e365e2  include/xrpl/protocol/SecretKey.h
fd657e6d8f7b498bd14ad07823f72560fcd743d0986fad89fd8fcf1efe1129e2  src/libxrpl/protocol/PublicKey.cpp
60871a708fadcefcab444ed2ddd390a366e422684e6fb8a22c5183c63106176a  src/libxrpl/protocol/SecretKey.cpp
EOF
anchor() {
    file="$1"; line="$2"; text="$3"
    actual="$(sed -n "${line}p" "$file")"
    case "$actual" in
        *"$text"*) echo "anchor OK $file:$line" ;;
        *) echo "anchor FAIL $file:$line expected substring: $text"; echo "  got: $actual"; exit 1 ;;
    esac
}
anchor include/xrpl/protocol/KeyType.h 28 "enum class KeyType"
anchor include/xrpl/protocol/KeyType.h 29 "secp256k1 = 0"
anchor include/xrpl/protocol/KeyType.h 30 "ed25519 = 1"
anchor include/xrpl/protocol/PublicKey.h 52 "33 byte"
anchor include/xrpl/protocol/PublicKey.h 57 "prefix constant 0xED"
anchor include/xrpl/protocol/PublicKey.h 65 "size_ = 33"
anchor include/xrpl/protocol/SecretKey.h 40 "buf_[32]"
anchor include/xrpl/protocol/SecretKey.h 132 "generateSecretKey"
anchor include/xrpl/protocol/SecretKey.h 136 "derivePublicKey"
anchor include/xrpl/protocol/SecretKey.h 160 "signDigest"
anchor src/libxrpl/protocol/PublicKey.cpp 130 "ecdsaCanonicality"
anchor src/libxrpl/protocol/PublicKey.cpp 145 "sig.size() > 72"
anchor src/libxrpl/protocol/PublicKey.cpp 172 "ed25519Canonical"
anchor src/libxrpl/protocol/PublicKey.cpp 224 "publicKeyType"
anchor src/libxrpl/protocol/PublicKey.cpp 228 "slice[0] == 0xED"
anchor src/libxrpl/protocol/PublicKey.cpp 231 "slice[0] == 0x02"
anchor src/libxrpl/protocol/PublicKey.cpp 239 "verifyDigest"
anchor src/libxrpl/protocol/PublicKey.cpp 246 "secp256k1 required"
anchor src/libxrpl/protocol/PublicKey.cpp 263 "secp256k1_ecdsa_signature_parse_der"
anchor src/libxrpl/protocol/PublicKey.cpp 272 "secp256k1_ecdsa_signature_normalize"
anchor src/libxrpl/protocol/PublicKey.cpp 289 "verify("
anchor src/libxrpl/protocol/PublicKey.cpp 300 "sha512Half(m)"
anchor src/libxrpl/protocol/PublicKey.cpp 304 "ed25519Canonical(sig)"
anchor src/libxrpl/protocol/PublicKey.cpp 311 "ed25519_sign_open"
anchor src/libxrpl/protocol/SecretKey.cpp 107 "sha512Half(buf)"
anchor src/libxrpl/protocol/SecretKey.cpp 109 "secp256k1_ec_seckey_verify"
anchor src/libxrpl/protocol/SecretKey.cpp 138 "class Generator"
anchor src/libxrpl/protocol/SecretKey.cpp 166 "sha512Half_s(buf)"
anchor src/libxrpl/protocol/SecretKey.cpp 212 "secp256k1_ec_seckey_tweak_add"
anchor src/libxrpl/protocol/SecretKey.cpp 230 "signDigest"
anchor src/libxrpl/protocol/SecretKey.cpp 242 "secp256k1_nonce_function_rfc6979"
anchor src/libxrpl/protocol/SecretKey.cpp 256 "sign(PublicKey"
anchor src/libxrpl/protocol/SecretKey.cpp 265 "ed25519_sign("
anchor src/libxrpl/protocol/SecretKey.cpp 299 "randomSecretKey"
anchor src/libxrpl/protocol/SecretKey.cpp 309 "generateSecretKey"
anchor src/libxrpl/protocol/SecretKey.cpp 313 "sha512Half_s"
anchor src/libxrpl/protocol/SecretKey.cpp 331 "derivePublicKey"
anchor src/libxrpl/protocol/SecretKey.cpp 337 "secp256k1_ec_pubkey_create"
anchor src/libxrpl/protocol/SecretKey.cpp 359 "buf[0] = 0xED"
anchor src/libxrpl/protocol/SecretKey.cpp 360 "ed25519_publickey"
anchor src/libxrpl/protocol/SecretKey.cpp 369 "generateKeyPair"
anchor src/libxrpl/protocol/SecretKey.cpp 386 "randomKeyPair"
echo "PIN VERIFICATION PASSED commit 0085a1ff885d6a446369cf73a4430f75af22be55"
