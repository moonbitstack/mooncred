// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A SubjectPublicKeyInfo: the algorithm OID, the parameter OID when the algorithm takes one, and
/// the key bits.
#derive(Eq, Debug)
pub(all) struct Spki {
  alg : String
  params : String?
  domain : Bytes?
  key : @asn1.Bits
}

///|
/// An AlgorithmIdentifier from its DER.
pub fn algorithm(der : BytesView) -> (String, Bytes?) raise @asn1.Refused {
  let (oid, params) = read_alg(@asn1.only(der))
  (oid, params.map(p => p.to_owned()))
}

///|
fn read_alg(tlv : @asn1.Tlv) -> (String, BytesView?) raise @asn1.Refused {
  if tlv.tag != 0x30 {
    raise @asn1.Malformed("AlgorithmIdentifier is not a SEQUENCE")
  }
  let items = tlv.items()
  if items.length() == 0 || items.length() > 2 {
    raise @asn1.Malformed(
      "AlgorithmIdentifier is not an OID and its parameters",
    )
  }
  let params = if items.length() == 2 { Some(items[1].raw) } else { None }
  (items[0].oid(), params)
}

///|
fn read_spki(tlv : @asn1.Tlv) -> Spki raise @asn1.Refused {
  if tlv.tag != 0x30 {
    raise @asn1.Malformed("SubjectPublicKeyInfo is not a SEQUENCE")
  }
  let items = tlv.items()
  if items.length() != 2 {
    raise @asn1.Malformed("SubjectPublicKeyInfo is not an algorithm and a key")
  }
  let (alg, params) = read_alg(items[0])
  let domain = if alg == oid_dsa || alg == oid_dh || alg == oid_dh_pkcs3 {
    params.map(p => p.to_owned())
  } else {
    None
  }
  let params = match params {
    Some(p) if alg == oid_rsa_pss => Some(digest_oid(pss_params(Some(p))))
    Some(p) => {
      let t = @asn1.only(p)
      if t.tag == 0x06 {
        Some(t.oid())
      } else {
        None
      }
    }
    None => None
  }
  { alg, params, domain, key: items[1].bits(), }
}

///|
/// Read a bare SubjectPublicKeyInfo.
pub fn Spki::read(der : BytesView) -> Spki raise @asn1.Refused {
  read_spki(@asn1.only(der))
}

///|
/// The P-256 public key a SubjectPublicKeyInfo carries.
pub fn Spki::p256(self : Spki) -> @ecdsa.PublicKey raise @asn1.Refused {
  if self.alg == oid_ec_key && self.params != Some(oid_p256) {
    raise @asn1.Unsupported("elliptic curve other than prime256v1")
  }
  ec_key(self)
}

///|
/// The RSA public key a SubjectPublicKeyInfo carries.
pub fn Spki::rsa(
  self : Spki,
  digest~ : @rsa.Digest = Sha256,
  scheme~ : @rsa.Scheme = Pkcs1,
) -> @rsa.PublicKey raise @asn1.Refused {
  let (digest, scheme) = if self.alg == oid_rsa {
    (digest, scheme)
  } else if self.alg == oid_rsa_pss {
    pss_scheme(
      match self.params {
        Some(oid) => digest_named(oid)
        None => Sha256
      },
    )
  } else {
    raise @asn1.Unsupported("public key algorithm " + self.alg)
  }
  let seq = @asn1.only(key_octets(self)[:])
  if seq.tag != 0x30 {
    raise @asn1.Malformed("RSAPublicKey is not a SEQUENCE")
  }
  let items = seq.items()
  if items.length() != 2 {
    raise @asn1.Malformed("RSAPublicKey is not a modulus and an exponent")
  }
  let n = items[0].int().to_octets()
  let e = items[1].int().to_octets()
  @rsa.PublicKey::new(n[:], e[:], digest~, scheme~) catch {
    _ => raise @asn1.Malformed("RSAPublicKey carries an unusable modulus")
  }
}

///|
/// The public key a SubjectPublicKeyInfo carries.
pub fn Spki::key(self : Spki) -> Key raise @asn1.Refused {
  match self.alg {
    a if a == oid_rsa || a == oid_rsa_pss => Rsa(self.rsa())
    a if a == oid_ec_key => Ec(ec_key(self))
    a if a == oid_ed25519 => {
      if self.params is Some(_) {
        raise @asn1.Malformed("Ed25519 key with parameters")
      }
      let k = key_octets(self)
      Ed25519(
        @ed25519.PublicKey::new(k[:]) catch {
          _ => raise @asn1.Malformed("Ed25519 key is not 32 octets")
        },
      )
    }
    a if a == oid_ed448 => {
      if self.params is Some(_) {
        raise @asn1.Malformed("Ed448 key with parameters")
      }
      let k = key_octets(self)
      Ed448(
        @ed448.PublicKey::new(k[:]) catch {
          _ => raise @asn1.Malformed("Ed448 key is not 57 octets")
        },
      )
    }
    a if a == oid_x25519 => {
      if self.params is Some(_) {
        raise @asn1.Malformed("X25519 key with parameters")
      }
      let k = key_octets(self)
      if k.length() != 32 {
        raise @asn1.Malformed("X25519 key is not 32 octets")
      }
      X25519(k)
    }
    a if ml_dsa_of(a) is Some(kind) => MlDsa(ml_dsa_key(self, kind))
    a if ml_kem_of(a) is Some(kind) => MlKem(ml_kem_key(self, kind))
    a if a == oid_dsa => Dsa(dsa_key(self))
    a if a == oid_dh || a == oid_dh_pkcs3 => dh_key(self)
    a => raise @asn1.Unsupported("public key algorithm " + a)
  }
}

///|
/// The SubjectPublicKeyInfo for a public key.
pub fn Spki::encode(key : Key) -> Bytes {
  match key {
    Rsa(k) =>
      @asn1.sequence([
        @asn1.sequence([@asn1.oid([1, 2, 840, 113549, 1, 1, 1]), @asn1.null()]),
        @asn1.bit_string(
          @asn1.sequence([
            @asn1.integer(k.modulus()),
            @asn1.integer(k.exponent()),
          ]),
        ),
      ])
    Ec(k) =>
      @asn1.sequence([
        @asn1.sequence([
          @asn1.oid([1, 2, 840, 10045, 2, 1]),
          @asn1.oid(curve_arcs(k.curve())),
        ]),
        @asn1.bit_string(k.bytes()),
      ])
    Ed25519(k) =>
      @asn1.sequence([
        @asn1.sequence([@asn1.oid([1, 3, 101, 112])]),
        @asn1.bit_string(k.bytes()),
      ])
    Ed448(k) =>
      @asn1.sequence([
        @asn1.sequence([@asn1.oid([1, 3, 101, 113])]),
        @asn1.bit_string(k.bytes()),
      ])
    X25519(k) =>
      @asn1.sequence([
        @asn1.sequence([@asn1.oid([1, 3, 101, 110])]),
        @asn1.bit_string(k),
      ])
    MlDsa(k) =>
      @asn1.sequence([
        @asn1.sequence([@asn1.oid(ml_dsa_arcs(k.kind()))]),
        @asn1.bit_string(k.bytes()),
      ])
    MlKem(k) =>
      @asn1.sequence([
        @asn1.sequence([@asn1.oid(ml_kem_arcs(k.kind()))]),
        @asn1.bit_string(k.bytes()),
      ])
    Dsa(k) =>
      @asn1.sequence([
        @asn1.sequence([
          @asn1.oid([1, 2, 840, 10040, 4, 1]),
          dss_parms(k.domain()),
        ]),
        @asn1.bit_string(@asn1.integer(k.bytes())),
      ])
    Dh(prime~, generator~, public~) =>
      @asn1.sequence([
        @asn1.sequence([
          @asn1.oid([1, 2, 840, 113549, 1, 3, 1]),
          dh_parameter(prime, generator),
        ]),
        @asn1.bit_string(@asn1.integer(public)),
      ])
  }
}

///|
/// Whether this SubjectPublicKeyInfo carries `key`.
pub fn Spki::holds(self : Spki, key : Key) -> Bool {
  let held = self.key() catch { _ => return false }
  held == key
}

///|
pub extend Spki with Debug::{to_repr}

///|
pub extend Spki with Eq::{not_equal, equal}
