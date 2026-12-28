// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A private key as a server signs or agrees with.
pub(all) enum PrivateKey {
  Rsa(@rsa.PrivateKey)
  Ec(@ecdsa.PrivateKey)
  Ed25519(@ed25519.PrivateKey)
  Ed448(@ed448.PrivateKey)
  X25519(Bytes)
  MlDsa(@mldsa.PrivateKey)
  MlKem(@mlkem.PrivateKey)
  Dsa(@dsa.PrivateKey)
  Dh(prime~ : Bytes, generator~ : Bytes, secret~ : Bytes)
}

///|
/// Read a private key from DER (PKCS#8, SEC1, or PKCS#1).
pub fn PrivateKey::read(der : BytesView) -> PrivateKey raise @asn1.Refused {
  let seq = @asn1.only(der)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("private key is not a SEQUENCE")
  }
  let items = seq.items()
  if items.length() < 2 || items[0].tag != 0x02 {
    raise @asn1.Malformed("private key does not open with a version")
  }
  match items[1].tag {
    0x30 => pkcs8(items)
    0x04 => sec1(items, None)
    0x02 => pkcs1(items)
    _ => raise @asn1.Malformed("private key is in no known form")
  }
}

///|
/// Read the first private key in a PEM file.
pub fn PrivateKey::pem(text : String) -> PrivateKey raise @asn1.Refused {
  if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") ||
    text.contains("Proc-Type: 4,ENCRYPTED") {
    raise @asn1.Unsupported("encrypted private key")
  }
  for label in ["PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY"] {
    if pems(text, label~) is [der, ..] {
      return PrivateKey::read(der[:])
    }
  }
  raise @asn1.Malformed("no private key in the PEM text")
}

///|
/// Read an encrypted PKCS#8 key.
pub fn PrivateKey::read_encrypted(
  der : BytesView,
  passphrase~ : StringView,
) -> PrivateKey raise @pbe.Refused {
  let plain = @pbe.Encrypted::parse(der).decrypt(passphrase~)
  PrivateKey::read(plain[:]) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise @pbe.Malformed(m)
  }
}

///|
/// Read an encrypted PKCS#8 key from PEM text.
pub fn PrivateKey::pem_encrypted(
  text : String,
  passphrase~ : StringView,
) -> PrivateKey raise @pbe.Refused {
  let der = pems(text, label="ENCRYPTED PRIVATE KEY") catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise @pbe.Malformed(m)
  }
  guard der is [first, ..] else {
    raise @pbe.Malformed("no encrypted private key in the PEM text")
  }
  PrivateKey::read_encrypted(first[:], passphrase~)
}

///|
/// The PKCS#8 PrivateKeyInfo for a key in hand (RFC 5958).
pub fn PrivateKey::pkcs8(self : PrivateKey) -> Bytes raise @asn1.Refused {
  match self {
    Ec(k) => {
      let arcs = curve_arcs(k.curve())
      let inner = @asn1.sequence([
        @asn1.integer(b"\x01"),
        @asn1.octet_string(k.bytes()),
        @asn1.tlv(0xa1, @asn1.bit_string(k.public().bytes())),
      ])
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([@asn1.oid([1, 2, 840, 10045, 2, 1]), @asn1.oid(arcs)]),
        @asn1.octet_string(inner),
      ])
    }
    Ed25519(k) =>
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([@asn1.oid([1, 3, 101, 112])]),
        @asn1.octet_string(@asn1.octet_string(k.bytes())),
      ])
    Ed448(k) =>
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([@asn1.oid([1, 3, 101, 113])]),
        @asn1.octet_string(@asn1.octet_string(k.bytes())),
      ])
    X25519(k) =>
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([@asn1.oid([1, 3, 101, 110])]),
        @asn1.octet_string(@asn1.octet_string(k)),
      ])
    MlDsa(k) =>
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([@asn1.oid(ml_dsa_arcs(k.kind()))]),
        @asn1.octet_string(@asn1.octet_string(k.bytes())),
      ])
    MlKem(k) =>
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([@asn1.oid(ml_kem_arcs(k.kind()))]),
        @asn1.octet_string(@asn1.octet_string(k.bytes())),
      ])
    Dh(prime~, generator~, secret~) =>
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([
          @asn1.oid([1, 2, 840, 113549, 1, 3, 1]),
          dh_parameter(prime, generator),
        ]),
        @asn1.octet_string(@asn1.integer(secret)),
      ])
    Dsa(k) =>
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([
          @asn1.oid([1, 2, 840, 10040, 4, 1]),
          dss_parms(k.domain()),
        ]),
        @asn1.octet_string(@asn1.integer(k.bytes())),
      ])
    Rsa(_) =>
      raise @asn1.Unsupported(
        "an RSA key cannot be re-encoded from @rsa.PrivateKey; encrypt the PKCS#8 octets instead",
      )
  }
}

///|
/// Encrypt a key under a passphrase as EncryptedPrivateKeyInfo (RFC 5958 §2).
pub fn PrivateKey::encrypt(
  self : PrivateKey,
  passphrase~ : StringView,
  salt~ : BytesView,
  iv~ : BytesView,
  scheme~ : @pbe.Scheme = @pbe.Aes256Cbc,
  rounds~ : Int32 = 100_000,
) -> Bytes raise @pbe.Refused {
  let plain = PrivateKey::pkcs8(self) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise @pbe.Malformed(m)
  }
  @pbe.encrypt(plain[:], passphrase~, salt~, iv~, scheme~, rounds~)
}

///|
/// Encrypt a key as an `ENCRYPTED PRIVATE KEY` PEM block.
pub fn PrivateKey::encrypt_pem(
  self : PrivateKey,
  passphrase~ : StringView,
  salt~ : BytesView,
  iv~ : BytesView,
  scheme~ : @pbe.Scheme = @pbe.Aes256Cbc,
  rounds~ : Int32 = 100_000,
) -> String raise @pbe.Refused {
  let der = self.encrypt(passphrase~, salt~, iv~, scheme~, rounds~)
  pem_wrap(der[:], label="ENCRYPTED PRIVATE KEY")
}

///|
/// The plaintext PKCS#8 PEM block.
pub fn PrivateKey::pkcs8_pem(self : PrivateKey) -> String raise @asn1.Refused {
  pem_wrap(PrivateKey::pkcs8(self)[:], label="PRIVATE KEY")
}

///|
/// The public half of this private key.
pub fn PrivateKey::public(self : PrivateKey) -> Key {
  match self {
    Rsa(k) => Rsa(k.public())
    Ec(k) => Ec(k.public())
    Ed25519(k) => Ed25519(k.public())
    Ed448(k) => Ed448(k.public())
    X25519(k) =>
      X25519(@x25519.public(k[:]) catch { _ => Bytes::make(32, b'\x00') })
    MlDsa(k) => MlDsa(k.public_key())
    MlKem(k) => MlKem(k.encapsulation_key())
    Dsa(k) => Dsa(k.public())
    Dh(prime~, generator~, secret~) => {
      let p = BigInt::from_octets(prime[:])
      let y = BigInt::from_octets(generator[:]).pow(
        BigInt::from_octets(secret[:]),
        modulus=p,
      )
      Dh(prime~, generator~, public=y.to_octets())
    }
  }
}

///|
pub impl Eq for Key with fn equal(a, b) {
  match (a, b) {
    (Rsa(x), Rsa(y)) =>
      x.modulus() == y.modulus() && x.exponent() == y.exponent()
    (Ec(x), Ec(y)) => x.curve() == y.curve() && x.bytes() == y.bytes()
    (Ed25519(x), Ed25519(y)) => x.bytes() == y.bytes()
    (Ed448(x), Ed448(y)) => x.bytes() == y.bytes()
    (X25519(x), X25519(y)) => x == y
    (MlDsa(x), MlDsa(y)) => x.kind() == y.kind() && x.bytes() == y.bytes()
    (MlKem(x), MlKem(y)) => x.kind() == y.kind() && x.bytes() == y.bytes()
    (Dsa(x), Dsa(y)) =>
      dss_parms(x.domain()) == dss_parms(y.domain()) && x.bytes() == y.bytes()
    (
      Dh(prime=p1, generator=g1, public=y1),
      Dh(prime=p2, generator=g2, public=y2),
    ) =>
      BigInt::from_octets(p1[:]) == BigInt::from_octets(p2[:]) &&
      BigInt::from_octets(g1[:]) == BigInt::from_octets(g2[:]) &&
      BigInt::from_octets(y1[:]) == BigInt::from_octets(y2[:])
    _ => false
  }
}

///|
pub extend Key with Eq::{equal, not_equal}
