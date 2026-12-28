// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
priv enum Scheme {
  Pkcs1(@rsa.Digest)
  Pss(@rsa.Digest)
  Ecdsa(@sha2.Kind)
  Eddsa
  Ed448
  MlDsa(@mldsa.Kind)
  Dsa(@sha2.Kind)
}

///|
/// The digest an AlgorithmIdentifier inside RSASSA-PSS-params names (RFC 4055 §2.1). Only the
/// SHA-2 digests webpki and Go accept; the parameters must be NULL or absent.
fn pss_digest(t : @asn1.Tlv) -> @rsa.Digest raise @asn1.Refused {
  let (oid, params) = read_alg(t)
  if params is Some(p) && p.to_owned() != b"\x05\x00" {
    raise @asn1.Malformed("digest AlgorithmIdentifier has parameters")
  }
  match oid {
    "2.16.840.1.101.3.4.2.1" => Sha256
    "2.16.840.1.101.3.4.2.2" => Sha384
    "2.16.840.1.101.3.4.2.3" => Sha512
    o => raise @asn1.Unsupported("RSASSA-PSS digest " + o)
  }
}

///|
fn digest_size(d : @rsa.Digest) -> Int32 {
  match d {
    Sha1 => 20
    Sha224 => 28
    Sha256 => 32
    Sha384 => 48
    Sha512 => 64
    Sha512_224 | Sha3_224 => 28
    Sha512_256 | Sha3_256 => 32
    Sha3_384 => 48
    Sha3_512 => 64
  }
}

///|
/// RSASSA-PSS-params (RFC 4055 §3.1), held to the one shape anyone issues: SHA-256, SHA-384 or
/// SHA-512, MGF1 over the same digest, a salt as long as the digest, the trailer left at its
/// default. Go and webpki accept exactly this; a certificate signed otherwise is refused as an
/// unsupported algorithm rather than checked under parameters nobody else would honour.
fn pss_params(params : BytesView?) -> @rsa.Digest raise @asn1.Refused {
  let seq = match params {
    Some(p) => @asn1.only(p)
    None =>
      raise @asn1.Unsupported("RSASSA-PSS with default (SHA-1) parameters")
  }
  if seq.tag != 0x30 {
    raise @asn1.Malformed("RSASSA-PSS-params is not a SEQUENCE")
  }
  let mut digest : @rsa.Digest? = None
  let mut mgf : @rsa.Digest? = None
  let mut salt : Int32? = None
  for f in seq.items() {
    let inner = @asn1.only(f.value)
    match f.tag {
      0xa0 => digest = Some(pss_digest(inner))
      0xa1 => {
        let (oid, p) = read_alg(inner)
        if oid != "1.2.840.113549.1.1.8" {
          raise @asn1.Unsupported("RSASSA-PSS mask generation " + oid)
        }
        guard p is Some(p) else {
          raise @asn1.Malformed("MGF1 without a digest")
        }
        mgf = Some(pss_digest(@asn1.only(p)))
      }
      0xa2 => {
        let n = inner.int()
        if n < (0 : BigInt) || n > (1024 : BigInt) {
          raise @asn1.Malformed("RSASSA-PSS salt length out of range")
        }
        salt = Some(n.to_int())
      }
      0xa3 =>
        if inner.int() != (1 : BigInt) {
          raise @asn1.Malformed("RSASSA-PSS trailer field is not 1")
        }
      _ => raise @asn1.Malformed("unexpected field in RSASSA-PSS-params")
    }
  }
  guard digest is Some(d) else {
    raise @asn1.Unsupported("RSASSA-PSS with the default SHA-1 digest")
  }
  if mgf != Some(d) || salt != Some(digest_size(d)) {
    raise @asn1.Unsupported("RSASSA-PSS parameters other than the digest's own")
  }
  d
}

///|
/// The scheme a signature AlgorithmIdentifier names. SHA-1 and SHA-224 signatures are refused:
/// a trust anchor's own signature is never checked, so the only place SHA-1 survives in a
/// modern chain needs no support here.
///
/// The ML-DSA identifiers are the same three that name the public keys (RFC 9881 §3), with their
/// parameters absent; the signature they cover is the pure one — the `ctx` of FIPS 204 §5.2 is the
/// empty string, which is what `@mldsa` signs with by default. HashML-DSA is refused, as §8.3
/// requires: its identifiers would let one key be read as two algorithms.
fn scheme_of(oid : String, params : BytesView?) -> Scheme raise @asn1.Refused {
  let none = params is None
  let null = params is Some(p) && p.to_owned() == b"\x05\x00"
  match ml_dsa_of(oid) {
    Some(kind) => {
      if !none {
        raise @asn1.Malformed("signature algorithm " + oid + " with parameters")
      }
      return MlDsa(kind)
    }
    None => ()
  }
  match oid {
    "1.2.840.113549.1.1.11" if none || null => Pkcs1(Sha256)
    "1.2.840.113549.1.1.12" if none || null => Pkcs1(Sha384)
    "1.2.840.113549.1.1.13" if none || null => Pkcs1(Sha512)
    "1.2.840.113549.1.1.10" => Pss(pss_params(params))
    "1.2.840.10045.4.3.2" if none => Ecdsa(Sha256)
    "1.2.840.10045.4.3.3" if none => Ecdsa(Sha384)
    "1.2.840.10045.4.3.4" if none => Ecdsa(Sha512)
    "1.3.101.112" if none => Eddsa
    "1.3.101.113" if none => Ed448
    // RFC 5758 §3.1: DSA with SHA-2, parameters absent.
    "2.16.840.1.101.3.4.3.2" if none => Dsa(Sha256)
    "2.16.840.1.101.3.4.3.3" if none => Dsa(Sha384)
    "2.16.840.1.101.3.4.3.4" if none => Dsa(Sha512)
    "1.2.840.113549.1.1.11"
    | "1.2.840.113549.1.1.12"
    | "1.2.840.113549.1.1.13"
    | "1.2.840.10045.4.3.2"
    | "1.2.840.10045.4.3.3"
    | "1.2.840.10045.4.3.4"
    | "1.3.101.112" =>
      raise @asn1.Malformed(
        "signature algorithm " + oid + " with wrong parameters",
      )
    o => raise @asn1.Unsupported("signature algorithm " + o)
  }
}

///|
/// An ECDSA-Sig-Value (RFC 5480 §2.2) as the fixed-width `r || s` the verifier takes, or `None`
/// when either integer does not fit the curve — such a signature cannot be valid.
fn ecdsa_raw(sig : BytesView, size : Int32) -> Bytes? raise @asn1.Refused {
  let seq = @asn1.only(sig)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("ECDSA-Sig-Value is not a SEQUENCE")
  }
  let rs = seq.items()
  if rs.length() != 2 {
    raise @asn1.Malformed("ECDSA-Sig-Value is not an r and an s")
  }
  let r = rs[0].int()
  let s = rs[1].int()
  if r <= (0 : BigInt) || s <= (0 : BigInt) {
    return None
  }
  let ro = r.to_octets()
  let so = s.to_octets()
  if ro.length() > size || so.length() > size {
    return None
  }
  let buf = Buffer()
  buf.write_bytesview(r.to_octets(length=size))
  buf.write_bytesview(s.to_octets(length=size))
  Some(buf.to_bytes())
}

///|
/// Check a signature made over `tbs` against `key`. The algorithm is named by its OID and the
/// parameters of its AlgorithmIdentifier, exactly as a certificate, a certificate request, a
/// revocation list or a response carries them.
///
/// RSA PKCS#1 v1.5 and PSS with SHA-256, SHA-384 or SHA-512, ECDSA with the same three digests
/// on any of the four curves, Ed25519, and ML-DSA at the three sets of RFC 9881. An algorithm
/// outside that set raises `Unsupported` rather than returning false, so a caller cannot read
/// "not checked" as "checked and bad". A key of the wrong kind for the algorithm returns false:
/// no signature by that algorithm verifies under it.
pub fn signature_ok(
  tbs : BytesView,
  alg~ : String,
  params~ : Bytes?,
  sig~ : @asn1.Bits,
  key~ : Spki,
) -> Bool raise @asn1.Refused {
  let scheme = scheme_of(alg, params.map(p => p[:]))
  if sig.unused != 0 {
    raise @asn1.Malformed("signature BIT STRING has unused bits")
  }
  let bytes = sig.bytes[:]
  match (scheme, key.key()) {
    (Pkcs1(d), Rsa(k)) => rsa_with(k, d, Pkcs1).verify(tbs, bytes)
    (Pss(d), Rsa(k)) =>
      rsa_with(k, d, Pss(salt=Exact(digest_size(d)))).verify(tbs, bytes)
    (Ecdsa(kind), Ec(k)) => {
      let curve = k.curve()
      guard ecdsa_raw(bytes, curve.size()) is Some(raw) else { return false }
      let verifying = @ecdsa.PublicKey::with_hash(
        k.bytes()[:],
        () => (@sha2.Hasher::new(kind~) : &@spec.Hash),
        curve~,
      ) catch {
        _ => return false
      }
      verifying.verify(tbs, raw[:])
    }
    (Eddsa, Ed25519(k)) => k.verify(tbs, bytes)
    (Ed448, Ed448(k)) => k.verify(tbs, bytes)
    // A signature under a set other than the key's is not a signature: FIPS 204 fixes the
    // signature length per set, so the two cannot be swapped.
    (MlDsa(kind), MlDsa(k)) => k.kind() == kind && k.verify(tbs, bytes)
    (Dsa(kind), Dsa(k)) => {
      let domain = k.domain()
      guard ecdsa_raw(bytes, domain.size()) is Some(raw) else { return false }
      let verifying = @dsa.PublicKey::with_hash(
        k.bytes()[:],
        () => (@sha2.Hasher::new(kind~) : &@spec.Hash),
        domain~,
      ) catch {
        _ => return false
      }
      verifying.verify(tbs, raw[:])
    }
    _ => false
  }
}

///|
/// Check the certificate's signature under `issuer` — its issuer's key, or its own if it is
/// self-signed.
pub fn Cert::signed_by(self : Cert, issuer : Spki) -> Bool raise @asn1.Refused {
  signature_ok(
    self.tbs,
    alg=self.alg,
    params=self.params,
    sig=self.sig,
    key=issuer,
  )
}

///|
fn rsa_with(
  k : @rsa.PublicKey,
  digest : @rsa.Digest,
  scheme : @rsa.Scheme,
) -> @rsa.PublicKey raise @asn1.Refused {
  @rsa.PublicKey::new(k.modulus()[:], k.exponent()[:], digest~, scheme~) catch {
    _ => raise @asn1.Malformed("RSAPublicKey carries an unusable modulus")
  }
}
