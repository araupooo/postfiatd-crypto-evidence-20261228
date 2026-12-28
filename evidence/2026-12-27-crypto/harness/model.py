#!/usr/bin/env python3
"""Synthetic model of postfiatd key types, derivation, signing dispatch.

Standard library only. This does NOT execute postfiatd and performs no real
secp256k1 or ed25519 cryptography; all key/signature bytes are synthetic
fixtures modelling the control flow read in the pinned source. No real keys
or secrets are used.
"""
import hashlib, json, sys

G = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ED_ORDER = bytes([0x10]+[0]*14+[0x14,0xDE,0xF9,0xDE,0xA2,0xF7,0x9C,0xD6,0x58,0x12,0x63,0x1A,0x5C,0xF5,0xD3,0xED])
# fix length: order constant is 32 bytes (PublicKey.cpp:177-181)
ED_ORDER = bytes.fromhex("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed")

def sha512_half(b): return hashlib.sha512(b).digest()[:32]
def key_type_from_string(s): return {"secp256k1":0,"ed25519":1}.get(s)
def to_string(t): return {0:"secp256k1",1:"ed25519"}.get(t,"INVALID")
def public_key_type(b):
    if len(b)==33:
        if b[0]==0xED: return 1
        if b[0] in (0x02,0x03): return 0
    return None

def sig_part(buf, pos):
    if len(buf)-pos < 3 or buf[pos]!=0x02: return None, pos
    ln=buf[pos+1]; pos+=2
    if ln>len(buf)-pos or ln<1 or ln>33: return None,pos
    if buf[pos]&0x80: return None,pos
    if buf[pos]==0:
        if ln==1: return None,pos
        if not (buf[pos+1]&0x80): return None,pos
    return buf[pos:pos+ln], pos+ln

def ecdsa_canonicality(sig):
    if len(sig)<8 or len(sig)>72: return None
    if sig[0]!=0x30 or sig[1]!=len(sig)-2: return None
    r,pos=sig_part(sig,2); s,pos=sig_part(sig,pos) if r else (None,pos)
    if r is None or s is None or pos!=len(sig): return None
    R,S=int.from_bytes(r,"big"),int.from_bytes(s,"big")
    if R>=G or S>=G: return None
    return "canonical" if S>G-S else "fullyCanonical"

def der(r,s):
    def part(x):
        b=x.to_bytes(max(1,(x.bit_length()+7)//8),"big")
        if b[0]&0x80: b=b"\x00"+b
        return b"\x02"+bytes([len(b)])+b
    body=part(r)+part(s); return b"\x30"+bytes([len(body)])+body

def ed_canonical(sig):
    if len(sig)!=64: return False
    return sig[32:][::-1] < ED_ORDER

def root_candidate(seed16, seq):
    buf=bytearray(20); buf[:16]=seed16; buf[16:20]=seq.to_bytes(4,"big")
    return sha512_half(bytes(buf))
def tweak_candidate(gen33, seq, subseq):
    buf=bytearray(41); buf[:33]=gen33; buf[33:37]=seq.to_bytes(4,"big"); buf[37:41]=subseq.to_bytes(4,"big")
    return sha512_half(bytes(buf))
def valid_secp_scalar(b): return 0 < int.from_bytes(b,"big") < G
def derive_root(seed16, valid=valid_secp_scalar):
    for seq in range(128):
        c=root_candidate(seed16,seq)
        if valid(c): return c,seq
    raise RuntimeError("Unable to derive generator from seed")
def generate_secret(t, seed16):
    if t==1: return sha512_half(seed16)
    if t==0: return derive_root(seed16)[0]
    raise ValueError("generateSecretKey: unknown key type")
def derive_public(t, sk32):
    if t==0: return b"\x02"+hashlib.sha256(b"synthetic-secp-pub"+sk32).digest()[:32]
    if t==1: return b"\xed"+hashlib.sha256(b"synthetic-ed-pub"+sk32).digest()
    raise ValueError("derivePublicKey: bad key type")
def generate_keypair(t, seed16):
    # secp256k1: Generator(seed)(0) i.e. root tweaked by ordinal-0 tweak;
    # ed25519/default: generateSecretKey then derivePublicKey.
    if t==0:
        root,_=derive_root(seed16); gen=derive_public(0,root)
        tweak=tweak_candidate(gen,0,0)
        sk=((int.from_bytes(root,"big")+int.from_bytes(tweak,"big"))%G).to_bytes(32,"big")
        return derive_public(0,sk),sk
    sk=generate_secret(t,seed16); return derive_public(t,sk),sk

def sign_dispatch(pk, msg):
    t=public_key_type(pk)
    if t is None: return "error:invalid-type"
    if t==1: return ("ed25519_sign",msg,pk[1:])
    return ("secp256k1_ecdsa_sign",sha512_half(msg),"rfc6979","der")
def sign_digest_dispatch(pk, digest32):
    if public_key_type(pk)!=0: return "error:secp256k1-required"
    return ("secp256k1_ecdsa_sign",digest32,"rfc6979","der")
def verify_dispatch(pk,msg,sig,must_fully=False):
    t=public_key_type(pk)
    if t is None: return ("reject",)
    if t==0:
        c=ecdsa_canonicality(sig)
        if c is None: return ("reject",)
        if must_fully and c!="fullyCanonical": return ("reject",)
        return ("verifyDigest",sha512_half(msg),"normalize" if c!="fullyCanonical" else "direct")
    if not ed_canonical(sig): return ("reject",)
    return ("ed25519_sign_open",msg,pk[1:])

def main():
    checks=[]
    def ck(name,cond): checks.append((name,bool(cond)))
    seed=bytes(range(16)); msg=b"synthetic message"
    # KeyType strings (KeyType.h:28-54)
    ck("keytype-secp-value-0",key_type_from_string("secp256k1")==0)
    ck("keytype-ed-value-1",key_type_from_string("ed25519")==1)
    ck("keytype-unknown-none",key_type_from_string("rsa") is None)
    ck("keytype-empty-none",key_type_from_string("") is None)
    ck("tostring-secp",to_string(0)=="secp256k1")
    ck("tostring-ed-and-invalid",to_string(1)=="ed25519" and to_string(9)=="INVALID")
    # publicKeyType (PublicKey.cpp:224-237)
    ck("pktype-ed-prefix",public_key_type(b"\xed"+bytes(32))==1)
    ck("pktype-secp-02",public_key_type(b"\x02"+bytes(32))==0)
    ck("pktype-secp-03",public_key_type(b"\x03"+bytes(32))==0)
    ck("pktype-bad-prefix-04",public_key_type(b"\x04"+bytes(32)) is None)
    ck("pktype-bad-prefix-00",public_key_type(bytes(33)) is None)
    ck("pktype-short-32",public_key_type(b"\xed"+bytes(31)) is None)
    ck("pktype-long-34",public_key_type(b"\xed"+bytes(33)) is None)
    ck("pktype-empty",public_key_type(b"") is None)
    ck("pubkey-size-33",len(derive_public(0,bytes(32)))==33 and len(derive_public(1,bytes(32)))==33)
    ck("ed-pub-prefix-preserved",derive_public(1,bytes(32))[0]==0xED)
    # ecdsaCanonicality (PublicKey.cpp:130-170)
    ck("ecdsa-low-s-fully",ecdsa_canonicality(der(1,1))=="fullyCanonical")
    ck("ecdsa-high-s-canonical",ecdsa_canonicality(der(1,G-1))=="canonical")
    ck("ecdsa-half-s-fully",ecdsa_canonicality(der(7,(G-1)//2))=="fullyCanonical")
    ck("ecdsa-r-eq-order-reject",ecdsa_canonicality(der(G,1)) is None)
    ck("ecdsa-s-eq-order-reject",ecdsa_canonicality(der(1,G)) is None)
    ck("ecdsa-too-short",ecdsa_canonicality(b"\x30\x06\x02\x01\x01\x02\x01") is None)
    ck("ecdsa-too-long",ecdsa_canonicality(der(1,1)+bytes(70)) is None)
    ck("ecdsa-bad-header",ecdsa_canonicality(b"\x31"+der(1,1)[1:]) is None)
    ck("ecdsa-bad-length-byte",ecdsa_canonicality(bytes([0x30,99])+der(1,1)[2:]) is None)
    ck("ecdsa-trailing-bytes",ecdsa_canonicality(der(1,1)+b"\x00") is None)
    ck("ecdsa-negative-part",ecdsa_canonicality(b"\x30\x06\x02\x01\x80\x02\x01\x01") is None)
    ck("ecdsa-padded-zero-part",ecdsa_canonicality(b"\x30\x07\x02\x02\x00\x01\x02\x01\x01") is None)
    # ed25519Canonical (PublicKey.cpp:172-190)
    ck("edcanon-small-s",ed_canonical(bytes(32)+(1).to_bytes(32,"little")))
    ck("edcanon-zero-s",ed_canonical(bytes(64)))
    ck("edcanon-s-eq-order-reject",not ed_canonical(bytes(32)+ED_ORDER[::-1]))
    ck("edcanon-s-above-order-reject",not ed_canonical(bytes(32)+(int.from_bytes(ED_ORDER,"big")+1).to_bytes(32,"big")[::-1]))
    ck("edcanon-short-63",not ed_canonical(bytes(63)))
    ck("edcanon-long-65",not ed_canonical(bytes(65)))
    # Derivation (SecretKey.cpp:90-223,309-390)
    ck("root-buf-layout",root_candidate(seed,3)==sha512_half(seed+(3).to_bytes(4,"big")))
    ck("root-seq-changes-candidate",root_candidate(seed,0)!=root_candidate(seed,1))
    ck("root-first-valid-seq0",derive_root(seed)[1]==0)
    ck("root-retry-counter",derive_root(seed,valid=lambda b:b==root_candidate(seed,2))== (root_candidate(seed,2),2))
    try: derive_root(seed,valid=lambda b:False); exhausted=False
    except RuntimeError: exhausted=True
    ck("root-128-exhausted-throws",exhausted)
    ck("tweak-buf-layout",tweak_candidate(b"\x02"+bytes(32),5,6)==sha512_half(b"\x02"+bytes(32)+(5).to_bytes(4,"big")+(6).to_bytes(4,"big")))
    ck("ed-secret-sha512half-seed",generate_secret(1,seed)==sha512_half(seed))
    ck("secp-secret-is-root",generate_secret(0,seed)==derive_root(seed)[0])
    try: generate_secret(9,seed); bad=False
    except ValueError: bad=True
    ck("generate-secret-unknown-type",bad)
    pk0,sk0=generate_keypair(0,seed); pk1,sk1=generate_keypair(1,seed)
    ck("keypair-secp-ordinal0-differs-root",sk0!=derive_root(seed)[0] and public_key_type(pk0)==0)
    ck("keypair-ed-direct",sk1==sha512_half(seed) and public_key_type(pk1)==1)
    ck("keypair-deterministic",generate_keypair(0,seed)==(pk0,sk0) and generate_keypair(1,seed)==(pk1,sk1))
    # Sign / verify dispatch (SecretKey.cpp:230-297; PublicKey.cpp:239-318)
    ck("sign-secp-hashes-sha512half",sign_dispatch(pk0,msg)==("secp256k1_ecdsa_sign",sha512_half(msg),"rfc6979","der"))
    ck("sign-ed-raw-message-stripped-pub",sign_dispatch(pk1,msg)==("ed25519_sign",msg,pk1[1:]))
    ck("sign-invalid-type-error",sign_dispatch(bytes(33),msg)=="error:invalid-type")
    ck("signdigest-secp-ok",sign_digest_dispatch(pk0,bytes(32))[0]=="secp256k1_ecdsa_sign")
    ck("signdigest-ed-rejected",sign_digest_dispatch(pk1,bytes(32))=="error:secp256k1-required")
    ck("verify-secp-low-s-direct",verify_dispatch(pk0,msg,der(1,1))==("verifyDigest",sha512_half(msg),"direct"))
    ck("verify-secp-high-s-normalize",verify_dispatch(pk0,msg,der(1,G-1))[2]=="normalize")
    ck("verify-secp-mustfully-rejects-high-s",verify_dispatch(pk0,msg,der(1,G-1),True)==("reject",))
    ck("verify-secp-noncanonical-reject",verify_dispatch(pk0,msg,b"junkjunk")==("reject",))
    ck("verify-ed-strips-prefix",verify_dispatch(pk1,msg,bytes(64))==("ed25519_sign_open",msg,pk1[1:]))
    ck("verify-ed-noncanonical-gate",verify_dispatch(pk1,msg,bytes(32)+ED_ORDER[::-1])==("reject",))
    ck("verify-unknown-type-false",verify_dispatch(bytes(33),msg,bytes(64))==("reject",))
    passed=sum(1 for _,ok in checks if ok); total=len(checks)
    payload={"model":"synthetic; does not execute postfiatd","checks":[{"name":n,"passed":ok} for n,ok in checks],"passed":passed,"total":total}
    digest=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    payload["digest_sha256"]=digest
    out=sys.argv[1] if len(sys.argv)>1 else "harness.json"
    with open(out,"w") as f: json.dump(payload,f,indent=2,sort_keys=True); f.write("\n")
    for n,ok in checks: print(("PASS " if ok else "FAIL ")+n)
    print(f"passed {passed}/{total}")
    print(f"digest_sha256 {digest}")
    return 0 if passed==total else 1
if __name__=="__main__": sys.exit(main())
