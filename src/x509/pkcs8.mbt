// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn pkcs8(items : Array[@asn1.Tlv]) -> PrivateKey raise @asn1.Refused {
  if items.length() < 3 {
    raise @asn1.Malformed("PrivateKeyInfo is short of its key")
  }
  let version = items[0].int()
  if version != 0 && version != 1 {
    raise @asn1.Malformed("PrivateKeyInfo version is neither v1 nor v2")
  }
  let (alg, params) = read_alg(items[1])
  let inner = items[2].octets()
  if ml_dsa_of(alg) is Some(kind) {
    return ml_dsa_pkcs8(kind, params, inner, items[3:])
  }
  if ml_kem_of(alg) is Some(kind) {
    return ml_kem_pkcs8(kind, params, inner, items[3:])
  }
  match alg {
    a if a == oid_rsa => pkcs1(rsa_items(inner))
    a if a == oid_rsa_pss => {
      let (digest, scheme) = pss_scheme(
        if params is None {
          Sha256
        } else {
          pss_params(params)
        },
      )
      match pkcs1(rsa_items(inner)) {
        Rsa(key) => Rsa(key.with_scheme(digest~, scheme~))
        other => other
      }
    }
    a if a == oid_dsa => {
      guard params is Some(p) else {
        raise @asn1.Malformed("DSA key without its domain")
      }
      let domain = dsa_domain(p)
      let x = @asn1.only(inner).int()
      if x <= 0 || x >= domain.q() {
        raise @asn1.Malformed("DSA private value outside its subgroup")
      }
      Dsa(
        @dsa.PrivateKey::new(x.to_octets(length=domain.size())[:], domain~) catch {
          _ =>
            raise @asn1.Malformed("DSA private value wider than its subgroup")
        },
      )
    }
    a if a == oid_dh || a == oid_dh_pkcs3 => {
      guard params is Some(p) else {
        raise @asn1.Malformed("Diffie-Hellman key without its group")
      }
      let (prime, generator) = dh_group(p)
      let x = @asn1.only(inner).int()
      if x <= 0 || x >= prime - 1 {
        raise @asn1.Malformed("Diffie-Hellman private value outside its group")
      }
      Dh(
        prime=prime.to_octets(),
        generator=generator.to_octets(),
        secret=x.to_octets(),
      )
    }
    a if a == oid_ec_key => {
      guard params is Some(p) else {
        raise @asn1.Malformed("EC key without a named curve")
      }
      let key = @asn1.only(inner)
      if key.tag != 0x30 {
        raise @asn1.Malformed("ECPrivateKey is not a SEQUENCE")
      }
      sec1(key.items(), Some(curve_of(Some(@asn1.only(p).oid()))))
    }
    a if a == oid_ed25519 => {
      if params is Some(_) {
        raise @asn1.Malformed("Ed25519 key with parameters")
      }
      let seed = @asn1.only(inner).octets()
      let key = @ed25519.PrivateKey::new(seed) catch {
        _ => raise @asn1.Malformed("Ed25519 seed is not 32 octets")
      }
      match public_bits(items[3:], 1) {
        Some(bits) if bits != key.public().bytes() =>
          raise @asn1.Malformed("Ed25519 public key is not the seed's own")
        _ => ()
      }
      Ed25519(key)
    }
    a if a == oid_ed448 => {
      if params is Some(_) {
        raise @asn1.Malformed("Ed448 key with parameters")
      }
      let seed = @asn1.only(inner).octets()
      let key = @ed448.PrivateKey::new(seed) catch {
        _ => raise @asn1.Malformed("Ed448 seed is not 57 octets")
      }
      match public_bits(items[3:], 1) {
        Some(bits) if bits != key.public().bytes() =>
          raise @asn1.Malformed("Ed448 public key is not the seed's own")
        _ => ()
      }
      Ed448(key)
    }
    a if a == oid_x25519 => {
      if params is Some(_) {
        raise @asn1.Malformed("X25519 key with parameters")
      }
      let scalar = @asn1.only(inner).octets()
      if scalar.length() != 32 {
        raise @asn1.Malformed("X25519 private key is not 32 octets")
      }
      let pub_key = @x25519.public(scalar) catch {
        _ => raise @asn1.Malformed("X25519 private key is invalid")
      }
      match public_bits(items[3:], 1) {
        Some(bits) if bits != pub_key =>
          raise @asn1.Malformed("X25519 public key is not the scalar's own")
        _ => ()
      }
      X25519(scalar.to_owned())
    }
    a => raise @asn1.Unsupported("private key algorithm " + a)
  }
}

///|
fn ml_dsa_pkcs8(
  kind : @mldsa.Kind,
  params : BytesView?,
  inner : BytesView,
  after : ArrayView[@asn1.Tlv],
) -> PrivateKey raise @asn1.Refused {
  if params is Some(_) {
    raise @asn1.Malformed("ML-DSA key with parameters")
  }
  let choice = @asn1.only(inner)
  let key = match choice.tag {
    0x80 =>
      @mldsa.PrivateKey::from_seed(kind~, choice.value) catch {
        _ => raise @asn1.Malformed("ML-DSA seed is not 32 octets")
      }
    0x04 =>
      @mldsa.PrivateKey::new(kind~, choice.value) catch {
        _ =>
          raise @asn1.Malformed(
            "ML-DSA expanded key of the wrong length for its set",
          )
      }
    0x30 => {
      let halves = choice.items()
      if halves.length() != 2 || halves[0].tag != 0x04 || halves[1].tag != 0x04 {
        raise @asn1.Malformed("ML-DSA key is not a seed and an expanded key")
      }
      let key = @mldsa.PrivateKey::from_seed(kind~, halves[0].value) catch {
        _ => raise @asn1.Malformed("ML-DSA seed is not 32 octets")
      }
      if key.bytes() != halves[1].value.to_owned() {
        raise @asn1.Malformed(
          "the ML-DSA seed does not expand to the key beside it",
        )
      }
      key
    }
    _ => raise @asn1.Malformed("ML-DSA private key in no known form")
  }
  match public_bits(after, 1) {
    Some(bits) if bits != key.public_key().bytes() =>
      raise @asn1.Malformed("ML-DSA public key is not the private key's own")
    _ => ()
  }
  MlDsa(key)
}

///|
fn ml_kem_pkcs8(
  kind : @mlkem.Kind,
  params : BytesView?,
  inner : BytesView,
  after : ArrayView[@asn1.Tlv],
) -> PrivateKey raise @asn1.Refused {
  if params is Some(_) {
    raise @asn1.Malformed("ML-KEM key with parameters")
  }
  let choice = @asn1.only(inner)
  let key = match choice.tag {
    0x80 =>
      @mlkem.PrivateKey::from_seed(kind~, choice.value) catch {
        _ => raise @asn1.Malformed("ML-KEM seed is not 64 octets")
      }
    0x04 =>
      @mlkem.PrivateKey::new(kind~, choice.value) catch {
        _ => raise @asn1.Malformed("ML-KEM decapsulation key wrong length")
      }
    _ => raise @asn1.Malformed("ML-KEM private key in no known form")
  }
  match public_bits(after, 1) {
    Some(bits) if bits != key.encapsulation_key().bytes() =>
      raise @asn1.Malformed("ML-KEM public key is not the private key's own")
    _ => ()
  }
  MlKem(key)
}

///|
fn rsa_items(der : BytesView) -> Array[@asn1.Tlv] raise @asn1.Refused {
  let seq = @asn1.only(der)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("RSAPrivateKey is not a SEQUENCE")
  }
  seq.items()
}

///|
fn pkcs1(items : Array[@asn1.Tlv]) -> PrivateKey raise @asn1.Refused {
  if items[0].int() != 0 {
    raise @asn1.Unsupported("multi-prime RSA key")
  }
  if items.length() != 9 {
    raise @asn1.Malformed("RSAPrivateKey is not nine INTEGERs")
  }
  let n = items[1].int()
  let p = items[4].int()
  let q = items[5].int()
  if p * q != n {
    raise @asn1.Malformed("RSA primes do not multiply to the modulus")
  }
  let key = @rsa.PrivateKey::new_crt(
    n.to_octets()[:],
    items[2].int().to_octets()[:],
    items[3].int().to_octets()[:],
    p.to_octets()[:],
    q.to_octets()[:],
  ) catch {
    @spec.Weak =>
      raise @asn1.Malformed(
        "RSAPrivateKey's primes do not fit its private exponent",
      )
    _ => raise @asn1.Malformed("RSAPrivateKey carries an unusable modulus")
  }
  Rsa(key)
}

///|
fn sec1(
  items : Array[@asn1.Tlv],
  outer : @curve.Curve?,
) -> PrivateKey raise @asn1.Refused {
  if items.length() < 2 || items[0].int() != 1 {
    raise @asn1.Malformed("ECPrivateKey version is not 1")
  }
  let mut named = None
  for t in items[2:] {
    if @asn1.context(t.tag, 0) {
      named = Some(curve_of(Some(@asn1.only(t.value).oid())))
    }
  }
  let curve = match (outer, named) {
    (Some(a), Some(b)) if a != b =>
      raise @asn1.Malformed(
        "ECPrivateKey names another curve than its algorithm",
      )
    (Some(c), _) => c
    (None, Some(c)) => c
    (None, None) => raise @asn1.Malformed("EC key without a named curve")
  }
  let scalar = fixed(items[1].octets(), curve.size())
  let key = @ecdsa.PrivateKey::new(scalar[:], curve~) catch {
    _ => raise @asn1.Malformed("EC private key is out of range")
  }
  match public_bits(items[2:], 1) {
    Some(bits) if bits != key.public().bytes() =>
      raise @asn1.Malformed("EC public key is not the private key's own")
    _ => ()
  }
  Ec(key)
}

///|
fn fixed(scalar : BytesView, size : Int32) -> Bytes raise @asn1.Refused {
  let mut s = scalar
  while s.length() > size && s[0] == b'\x00' {
    s = s[1:]
  }
  if s.length() > size {
    raise @asn1.Malformed("EC private key is wider than its curve")
  }
  let out = Buffer()
  for _ in s.length()..<size {
    out.write_byte(b'\x00')
  }
  out.write_bytesview(s)
  out.to_bytes()
}

///|
fn public_bits(
  items : ArrayView[@asn1.Tlv],
  n : Int32,
) -> Bytes? raise @asn1.Refused {
  for t in items {
    if @asn1.context(t.tag, n) {
      let v = if (t.tag & 0x20) != 0 {
        @asn1.only(t.value).value
      } else {
        t.value
      }
      if v.length() == 0 || v[0] != b'\x00' {
        raise @asn1.Malformed("public key BIT STRING has unused bits")
      }
      return Some(v[1:].to_owned())
    }
  }
  None
}
