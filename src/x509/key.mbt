// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
let oid_ec_key : String = "1.2.840.10045.2.1"

///|
let oid_rsa : String = "1.2.840.113549.1.1.1"

///|
let oid_rsa_pss : String = "1.2.840.113549.1.1.10"

///|
let oid_dsa : String = "1.2.840.10040.4.1"

///|
let oid_dh : String = "1.2.840.10046.2.1"

///|
let oid_dh_pkcs3 : String = "1.2.840.113549.1.3.1"

///|
let oid_x25519 : String = "1.3.101.110"

///|
let oid_ed25519 : String = "1.3.101.112"

///|
let oid_ed448 : String = "1.3.101.113"

///|
let oid_p256 : String = "1.2.840.10045.3.1.7"

///|
let oid_p384 : String = "1.3.132.0.34"

///|
let oid_p521 : String = "1.3.132.0.35"

///|
let oid_secp256k1 : String = "1.3.132.0.10"

///|
let oid_brainpool_p256r1 : String = "1.3.36.3.3.2.8.1.1.7"

///|
let oid_brainpool_p384r1 : String = "1.3.36.3.3.2.8.1.1.11"

///|
let oid_brainpool_p512r1 : String = "1.3.36.3.3.2.8.1.1.13"

///|
let oid_ml_dsa_44 : String = "2.16.840.1.101.3.4.3.17"

///|
let oid_ml_dsa_65 : String = "2.16.840.1.101.3.4.3.18"

///|
let oid_ml_dsa_87 : String = "2.16.840.1.101.3.4.3.19"

///|
let oid_ml_kem_512 : String = "2.16.840.1.101.3.4.4.1"

///|
let oid_ml_kem_768 : String = "2.16.840.1.101.3.4.4.2"

///|
let oid_ml_kem_1024 : String = "2.16.840.1.101.3.4.4.3"

///|
fn ml_dsa_of(oid : String) -> @mldsa.Kind? {
  match oid {
    o if o == oid_ml_dsa_44 => Some(D44)
    o if o == oid_ml_dsa_65 => Some(D65)
    o if o == oid_ml_dsa_87 => Some(D87)
    _ => None
  }
}

///|
fn ml_dsa_arcs(kind : @mldsa.Kind) -> Array[Int32] {
  match kind {
    D44 => [2, 16, 840, 1, 101, 3, 4, 3, 17]
    D65 => [2, 16, 840, 1, 101, 3, 4, 3, 18]
    D87 => [2, 16, 840, 1, 101, 3, 4, 3, 19]
  }
}

///|
fn ml_kem_of(oid : String) -> @mlkem.Kind? {
  match oid {
    o if o == oid_ml_kem_512 => Some(K512)
    o if o == oid_ml_kem_768 => Some(K768)
    o if o == oid_ml_kem_1024 => Some(K1024)
    _ => None
  }
}

///|
fn ml_kem_arcs(kind : @mlkem.Kind) -> Array[Int32] {
  match kind {
    K512 => [2, 16, 840, 1, 101, 3, 4, 4, 1]
    K768 => [2, 16, 840, 1, 101, 3, 4, 4, 2]
    K1024 => [2, 16, 840, 1, 101, 3, 4, 4, 3]
  }
}

///|
/// A public key as a signature can be checked against or agreed upon.
pub(all) enum Key {
  Rsa(@rsa.PublicKey)
  Ec(@ecdsa.PublicKey)
  Ed25519(@ed25519.PublicKey)
  Ed448(@ed448.PublicKey)
  X25519(Bytes)
  MlDsa(@mldsa.PublicKey)
  MlKem(@mlkem.PublicKey)
  Dsa(@dsa.PublicKey)
  Dh(prime~ : Bytes, generator~ : Bytes, public~ : Bytes)
}

///|
fn dsa_domain(der : BytesView) -> @dsa.Domain raise @asn1.Refused {
  let seq = @asn1.only(der)
  let items = if seq.tag == 0x30 { seq.items() } else { [] }
  if items.length() != 3 {
    raise @asn1.Malformed("Dss-Parms is not a p, a q and a g")
  }
  @dsa.Domain::raw(items[0].int(), items[1].int(), items[2].int())
}

///|
fn dsa_key(spki : Spki) -> @dsa.PublicKey raise @asn1.Refused {
  guard spki.domain is Some(der) else {
    raise @asn1.Malformed("DSA key without its domain")
  }
  let domain = dsa_domain(der[:])
  let y = @asn1.only(key_octets(spki)[:]).int()
  if y <= 1 || y >= domain.p() {
    raise @asn1.Malformed("DSA public value outside its group")
  }
  @dsa.PublicKey::new(y.to_octets(length=domain.modulus_size())[:], domain~) catch {
    _ => raise @asn1.Malformed("DSA public value wider than its prime")
  }
}

///|
fn dh_group(der : BytesView) -> (BigInt, BigInt) raise @asn1.Refused {
  let seq = @asn1.only(der)
  let items = if seq.tag == 0x30 { seq.items() } else { [] }
  if items.length() < 2 {
    raise @asn1.Malformed("Diffie-Hellman parameters are not a p and a g")
  }
  let p = items[0].int()
  let g = items[1].int()
  if p <= 3 || g <= 1 || g >= p - 1 {
    raise @asn1.Malformed("Diffie-Hellman group out of range")
  }
  (p, g)
}

///|
fn dh_key(spki : Spki) -> Key raise @asn1.Refused {
  guard spki.domain is Some(der) else {
    raise @asn1.Malformed("Diffie-Hellman key without its group")
  }
  let (p, g) = dh_group(der[:])
  let y = @asn1.only(key_octets(spki)[:]).int()
  if y <= 1 || y >= p - 1 {
    raise @asn1.Malformed("Diffie-Hellman public value outside its group")
  }
  Dh(prime=p.to_octets(), generator=g.to_octets(), public=y.to_octets())
}

///|
fn dh_parameter(prime : Bytes, generator : Bytes) -> Bytes {
  @asn1.sequence([@asn1.integer(prime), @asn1.integer(generator)])
}

///|
fn dss_parms(domain : @dsa.Domain) -> Bytes {
  @asn1.sequence([
    @asn1.integer(domain.p().to_octets()),
    @asn1.integer(domain.q().to_octets()),
    @asn1.integer(domain.g().to_octets()),
  ])
}

///|
fn curve_of(oid : String?) -> @curve.Curve raise @asn1.Refused {
  match oid {
    Some(o) if o == oid_p256 => P256
    Some(o) if o == oid_p384 => P384
    Some(o) if o == oid_p521 => P521
    Some(o) if o == oid_secp256k1 => Secp256k1
    Some(o) if o == oid_brainpool_p256r1 => BrainpoolP256r1
    Some(o) if o == oid_brainpool_p384r1 => BrainpoolP384r1
    Some(o) if o == oid_brainpool_p512r1 => BrainpoolP512r1
    Some(o) => raise @asn1.Unsupported("elliptic curve " + o)
    None => raise @asn1.Malformed("EC key without a named curve")
  }
}

///|
fn curve_arcs(curve : @curve.Curve) -> Array[Int32] {
  match curve {
    P256 => [1, 2, 840, 10045, 3, 1, 7]
    P384 => [1, 3, 132, 0, 34]
    P521 => [1, 3, 132, 0, 35]
    Secp256k1 => [1, 3, 132, 0, 10]
    BrainpoolP256r1 => [1, 3, 36, 3, 3, 2, 8, 1, 1, 7]
    BrainpoolP384r1 => [1, 3, 36, 3, 3, 2, 8, 1, 1, 11]
    BrainpoolP512r1 => [1, 3, 36, 3, 3, 2, 8, 1, 1, 13]
  }
}

///|
fn key_octets(spki : Spki) -> Bytes raise @asn1.Refused {
  if spki.key.unused != 0 {
    raise @asn1.Malformed("public key BIT STRING has unused bits")
  }
  spki.key.bytes
}

///|
fn ec_key(spki : Spki) -> @ecdsa.PublicKey raise @asn1.Refused {
  if spki.alg != oid_ec_key {
    raise @asn1.Unsupported("public key algorithm " + spki.alg)
  }
  let curve = curve_of(spki.params)
  let pt = key_octets(spki)
  if pt.length() != 1 + 2 * curve.size() || pt[0] != b'\x04' {
    raise @asn1.Malformed("public key is not an uncompressed point")
  }
  @ecdsa.PublicKey::new(pt[:], curve~) catch {
    _ => raise @asn1.Malformed("public key is not a point on its curve")
  }
}

///|
fn pss_scheme(digest : @rsa.Digest) -> (@rsa.Digest, @rsa.Scheme) {
  (digest, Pss(salt=Exact(digest_size(digest))))
}

///|
fn digest_oid(digest : @rsa.Digest) -> String {
  match digest {
    Sha384 => "2.16.840.1.101.3.4.2.2"
    Sha512 => "2.16.840.1.101.3.4.2.3"
    _ => "2.16.840.1.101.3.4.2.1"
  }
}

///|
fn digest_named(oid : String) -> @rsa.Digest raise @asn1.Refused {
  match oid {
    "2.16.840.1.101.3.4.2.1" => Sha256
    "2.16.840.1.101.3.4.2.2" => Sha384
    "2.16.840.1.101.3.4.2.3" => Sha512
    o => raise @asn1.Unsupported("RSASSA-PSS digest " + o)
  }
}

///|
fn ml_dsa_key(
  spki : Spki,
  kind : @mldsa.Kind,
) -> @mldsa.PublicKey raise @asn1.Refused {
  if spki.params is Some(_) {
    raise @asn1.Malformed("ML-DSA key with parameters")
  }
  let pk = key_octets(spki)
  if pk.length() != kind.public_key() {
    raise @asn1.Malformed(
      "an ML-DSA key of \{pk.length()} octets where \{kind.public_key()} are asked for",
    )
  }
  @mldsa.PublicKey::new(kind~, pk[:]) catch {
    _ => raise @asn1.Malformed("ML-DSA public key of the wrong length")
  }
}

///|
fn ml_kem_key(
  spki : Spki,
  kind : @mlkem.Kind,
) -> @mlkem.PublicKey raise @asn1.Refused {
  if spki.params is Some(_) {
    raise @asn1.Malformed("ML-KEM key with parameters")
  }
  let ek = key_octets(spki)
  @mlkem.PublicKey::new(kind~, ek[:]) catch {
    _ => raise @asn1.Malformed("ML-KEM public key of the wrong length")
  }
}

///|
fn oid_der(dotted : String) -> Bytes raise @asn1.Refused {
  let arcs : Array[Int32] = []
  let mut value = 0
  let mut digits = 0
  for c in dotted {
    match c {
      '0'..<='9' => {
        value = value * 10 + (c.to_int() - '0'.to_int())
        digits = digits + 1
        if value > 2_000_000_000 {
          raise @asn1.Malformed("OID arc over 32 bits")
        }
      }
      '.' => {
        if digits == 0 {
          raise @asn1.Malformed("OID has an empty arc")
        }
        arcs.push(value)
        value = 0
        digits = 0
      }
      _ =>
        raise @asn1.Malformed(
          "OID has a character that is not a digit or a dot",
        )
    }
  }
  if digits == 0 {
    raise @asn1.Malformed("OID has an empty arc")
  }
  arcs.push(value)
  if arcs.length() < 2 {
    raise @asn1.Malformed("OID has fewer than two arcs")
  }
  @asn1.oid(arcs)
}
