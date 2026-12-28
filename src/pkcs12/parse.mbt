// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// PKCS#12 (RFC 7292) and PBMAC1 (RFC 9579) parsing.

///|
pub(all) suberror Refused {
  Malformed(String)
  Unsupported(String)
  Passphrase
}

///|
/// The MAC a PFX carries (RFC 7292 §4 or RFC 9579 PBMAC1).
pub(all) struct Mac {
  alg : String
  digest : Bytes
  salt : Bytes
  iterations : Int32
}

///|
/// A parsed PFX.
pub(all) struct Pfx {
  raw : BytesView
  version : Int32
  auth_safe : BytesView
  mac : Mac?
}

///|
/// Decrypted certificates and optional private key.
pub(all) struct Contents {
  certs : Array[Bytes]
  key : Bytes?
}

///|
let oid_data : Array[Int32] = [1, 2, 840, 113549, 1, 7, 1]

///|
let oid_encrypted_data : Array[Int32] = [1, 2, 840, 113549, 1, 7, 6]

///|
let oid_key_bag : Array[Int32] = [1, 2, 840, 113549, 1, 12, 10, 1, 1]

///|
let oid_shrouded_key_bag : Array[Int32] = [1, 2, 840, 113549, 1, 12, 10, 1, 2]

///|
let oid_cert_bag : Array[Int32] = [1, 2, 840, 113549, 1, 12, 10, 1, 3]

///|
let oid_x509_certificate : Array[Int32] = [1, 2, 840, 113549, 1, 9, 22, 1]

///|
let oid_sha256 : Array[Int32] = [2, 16, 840, 1, 101, 3, 4, 2, 1]

///|
let oid_pbmac1 : Array[Int32] = [1, 2, 840, 113549, 1, 5, 14]

///|
let oid_pbkdf2 : Array[Int32] = [1, 2, 840, 113549, 1, 5, 12]

///|
let oid_hmac_sha256 : Array[Int32] = [1, 2, 840, 113549, 2, 9]

///|
fn dotted(arcs : Array[Int32]) -> String {
  let out = StringBuilder()
  for i, a in arcs {
    if i > 0 {
      out.write_char('.')
    }
    out.write_string(a.to_string())
  }
  out.to_string()
}

///|
fn only(der : BytesView) -> @asn1.Tlv raise Refused {
  @asn1.only(der) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
}

///|
fn fields(t : @asn1.Tlv) -> Array[@asn1.Tlv] raise Refused {
  t.items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
}

///|
fn integer(t : @asn1.Tlv) -> BigInt raise Refused {
  t.int() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
}

///|
fn octets(t : @asn1.Tlv) -> BytesView raise Refused {
  t.octets() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
}

///|
fn oid_of(t : @asn1.Tlv) -> String raise Refused {
  t.oid() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
}

///|
/// Parse a PFX envelope.
pub fn parse(der : BytesView) -> Pfx raise Refused {
  let top = only(der)
  if top.tag != 0x30 {
    raise Malformed("PFX is not a SEQUENCE")
  }
  let items = fields(top)
  if items.length() < 2 || items.length() > 3 {
    raise Malformed("PFX is not a version, an authSafe and a MAC")
  }
  let version = integer(items[0]).to_int()
  if version != 3 {
    raise Malformed("PFX version is not v3")
  }
  let (kind, body) = content_info(items[1])
  if kind != dotted(oid_data) {
    raise Malformed("PFX authSafe is not id-data")
  }
  let inner = only(body)
  if inner.tag != 0x04 {
    raise Malformed("PFX authSafe is not an OCTET STRING")
  }
  let mac = if items.length() == 3 { Some(read_mac(items[2])) } else { None }
  { raw: top.raw, version, auth_safe: octets(inner).to_owned(), mac, }
}

///|
fn content_info(t : @asn1.Tlv) -> (String, BytesView) raise Refused {
  if t.tag != 0x30 {
    raise Malformed("ContentInfo is not a SEQUENCE")
  }
  let items = fields(t)
  if items.length() != 2 || items[0].tag != 0x06 || items[1].tag != 0xa0 {
    raise Malformed("ContentInfo is not an OID and a [0]")
  }
  (oid_of(items[0]), items[1].value)
}

///|
fn read_mac(t : @asn1.Tlv) -> Mac raise Refused {
  if t.tag != 0x30 {
    raise Malformed("MacData is not a SEQUENCE")
  }
  let items = fields(t)
  if items.length() < 2 || items.length() > 3 {
    raise Malformed("MacData is not a digest, a salt and a round count")
  }
  let info = fields(items[0])
  if info.length() != 2 {
    raise Malformed("DigestInfo is not an algorithm and a digest")
  }
  let alg = algorithm_oid(info[0])
  let digest = octets(info[1])
  if alg == dotted(oid_pbmac1) {
    let alg_fields = fields(info[0])
    if alg_fields.length() != 2 {
      raise Malformed("PBMAC1 missing parameters")
    }
    let (salt, iterations) = read_pbmac1_params(alg_fields[1])
    return { alg, digest: digest.to_owned(), salt, iterations, }
  }
  let salt = octets(items[1])
  let mut iterations = 1
  if items.length() == 3 {
    let n = integer(items[2])
    if n < (1 : BigInt) || n > (10_000_000 : BigInt) {
      raise Malformed("MacData round count out of range")
    }
    iterations = n.to_int()
  }
  { alg, digest: digest.to_owned(), salt: salt.to_owned(), iterations, }
}

///|
fn read_pbmac1_params(t : @asn1.Tlv) -> (Bytes, Int32) raise Refused {
  let seq = fields(t)
  if seq.length() != 2 {
    raise Malformed(
      "PBMAC1-params must have keyDerivationFunc and messageAuthScheme",
    )
  }
  let kdf_items = fields(seq[0])
  if kdf_items.length() != 2 || oid_of(kdf_items[0]) != dotted(oid_pbkdf2) {
    raise Unsupported("PBMAC1 KDF must be PBKDF2")
  }
  let p = fields(kdf_items[1])
  if p.length() < 2 {
    raise Malformed("PBKDF2-params missing salt or iterations")
  }
  let salt = octets(p[0]).to_owned()
  let iterations = integer(p[1]).to_int()
  if iterations < 1 || iterations > 100_000_000 {
    raise Malformed("PBMAC1 round count out of range")
  }
  (salt, iterations)
}

///|
fn algorithm_oid(t : @asn1.Tlv) -> String raise Refused {
  if t.tag != 0x30 {
    raise Malformed("AlgorithmIdentifier is not a SEQUENCE")
  }
  let items = fields(t)
  if items.length() == 0 || items.length() > 2 {
    raise Malformed("AlgorithmIdentifier is not an OID and its parameters")
  }
  oid_of(items[0])
}

///|
/// Whether the file carries a MAC.
pub fn Pfx::has_mac(self : Pfx) -> Bool {
  self.mac is Some(_)
}

///|
/// Verify the PFX MAC (PKCS#12 legacy or RFC 9579 PBMAC1).
pub fn Pfx::verify(self : Pfx, passphrase~ : StringView) -> Bool raise Refused {
  guard self.mac is Some(m) else { return false }
  if m.alg == dotted(oid_pbmac1) {
    let key = @pbkdf2.key(
      @utf8.encode(passphrase)[:],
      m.salt[:],
      () => hasher(Sha256),
      rounds=m.iterations,
      len=32,
    )
    let got = @hmac.mac(key[:], self.auth_safe, () => hasher(Sha256))
    return same(got, m.digest)
  }
  let (prf, size) = digest_of(m.alg)
  let key = @pbe.pkcs12_key_with(
    prf~,
    passphrase,
    m.salt[:],
    id=3,
    rounds=m.iterations,
    len=size,
  ) catch {
    @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
    @pbe.Passphrase => raise Passphrase
  }
  let got = @hmac.mac(key[:], self.auth_safe, () => hasher(prf))
  same(got, m.digest)
}

///|
fn digest_of(oid : String) -> (Prf, Int32) raise Refused {
  match oid {
    "1.3.14.3.2.26" => (Sha1, 20)
    "2.16.840.1.101.3.4.2.1" => (Sha256, 32)
    "2.16.840.1.101.3.4.2.2" => (Sha384, 48)
    "2.16.840.1.101.3.4.2.3" => (Sha512, 64)
    _ => raise Unsupported("MAC digest " + oid)
  }
}

///|
fn hasher(prf : Prf) -> &@spec.Hash {
  match prf {
    Sha1 => (@sha1.Hasher::new() : &@spec.Hash)
    Sha224 => (@sha2.Hasher::new(kind=Sha224) : &@spec.Hash)
    Sha256 => (@sha2.Hasher::new(kind=Sha256) : &@spec.Hash)
    Sha384 => (@sha2.Hasher::new(kind=Sha384) : &@spec.Hash)
    Sha512 => (@sha2.Hasher::new(kind=Sha512) : &@spec.Hash)
  }
}

///|
fn same(a : BytesView, b : BytesView) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i in 0..<a.length() {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
/// Open the container and return certificates and optional private key.
pub fn Pfx::contents(
  self : Pfx,
  passphrase~ : StringView,
) -> Contents raise Refused {
  let seq = only(self.auth_safe)
  if seq.tag != 0x30 {
    raise Malformed("AuthenticatedSafe is not a SEQUENCE")
  }
  let certs : Array[Bytes] = []
  let mut key : Bytes? = None
  for info in fields(seq) {
    let (kind, body) = content_info(info)
    let plain = if kind == dotted(oid_data) {
      let inner = only(body)
      if inner.tag != 0x04 {
        raise Malformed("a plain SafeContents is not an OCTET STRING")
      }
      octets(inner)
    } else if kind == dotted(oid_encrypted_data) {
      open_encrypted_data(body, passphrase~)
    } else {
      raise Unsupported("AuthenticatedSafe content type " + kind)
    }
    let (found, one) = read_safe_contents(plain, passphrase~)
    for c in found {
      certs.push(c)
    }
    if key is None {
      key = one
    }
  }
  { certs, key, }
}
