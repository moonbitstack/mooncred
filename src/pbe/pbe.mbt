// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// An EncryptedPrivateKeyInfo (RFC 5958 §2) covering PBES2 and PBES1.

///|
/// Why an encrypted key could not be read or written.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Unsupported(String)
  Passphrase
}

///|
/// The key derivation a file names, with what it needs to run.
#derive(Eq, Debug)
pub(all) enum Kdf {
  Pbkdf2(salt~ : Bytes, rounds~ : Int32, prf~ : String, length~ : Int32?)
  Pkcs12(salt~ : Bytes, rounds~ : Int32)
  Pbkdf1(salt~ : Bytes, rounds~ : Int32, md5~ : Bool)
}

///|
/// A parsed EncryptedPrivateKeyInfo.
#derive(Eq, Debug)
pub(all) struct Encrypted {
  raw : Bytes
  alg : String
  kdf : Kdf
  cipher : String?
  iv : Bytes?
  icv : Int32
  body : Bytes
}

///|
/// How to write an encrypted key.
pub(all) enum Scheme {
  Aes128Cbc
  Aes192Cbc
  Aes256Cbc
  Aes128Gcm
  Aes192Gcm
  Aes256Gcm
  TripleDesCbc
  LegacyTripleDes
  LegacyRc2
}

///|
let pbES2 : String = "1.2.840.113549.1.5.13"

///|
let pbkdf2_oid : String = "1.2.840.113549.1.5.12"

///|
let pbe_3des : String = "1.2.840.113549.1.12.1.3"

///|
let pbe_2des : String = "1.2.840.113549.1.12.1.4"

///|
let pbe_rc2_128 : String = "1.2.840.113549.1.12.1.5"

///|
let pbe_rc2_40 : String = "1.2.840.113549.1.12.1.6"

///|
let pbe_md5_des : String = "1.2.840.113549.1.5.3"

///|
let pbe_sha1_des : String = "1.2.840.113549.1.5.10"

///|
let aes128_cbc : String = "2.16.840.1.101.3.4.1.2"

///|
let aes192_cbc : String = "2.16.840.1.101.3.4.1.22"

///|
let aes256_cbc : String = "2.16.840.1.101.3.4.1.42"

///|
let aes128_gcm : String = "2.16.840.1.101.3.4.1.6"

///|
let aes192_gcm : String = "2.16.840.1.101.3.4.1.26"

///|
let aes256_gcm : String = "2.16.840.1.101.3.4.1.46"

///|
let aaa_3des : String = "1.2.840.113549.3.7"

///|
/// Read an EncryptedPrivateKeyInfo.
pub fn Encrypted::parse(der : BytesView) -> Encrypted raise Refused {
  let seq = @asn1.only(der) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if seq.tag != 0x30 {
    raise Malformed("EncryptedPrivateKeyInfo is not a SEQUENCE")
  }
  let items = seq.items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if items.length() != 2 {
    raise Malformed(
      "EncryptedPrivateKeyInfo is not an algorithm and a ciphertext",
    )
  }
  if items[0].tag != 0x30 {
    raise Malformed("the encryption algorithm is not a SEQUENCE")
  }
  let alg = items[0].items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if alg.length() == 0 || alg.length() > 2 {
    raise Malformed("the encryption algorithm is not an OID and its parameters")
  }
  let oid = alg[0].oid() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  let params = if alg.length() == 2 { Some(alg[1].raw) } else { None }
  let body = items[1].octets() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  let raw = seq.raw.to_owned()
  if oid == pbES2 {
    guard params is Some(p) else { raise Malformed("PBES2 without parameters") }
    let (kdf, cipher, iv, icv) = pbes2_params(p)
    return {
      raw,
      alg: oid,
      kdf,
      cipher: Some(cipher),
      iv: Some(iv),
      icv,
      body: body.to_owned(),
    }
  }
  guard params is Some(p) else { raise Malformed("PBES1 without parameters") }
  let (salt, rounds) = pbes1_params(p)
  let kdf = match oid {
    a if a == pbe_md5_des => Kdf::Pbkdf1(salt~, rounds~, md5=true)
    a if a == pbe_sha1_des => Kdf::Pbkdf1(salt~, rounds~, md5=false)
    a if a == pbe_3des || a == pbe_2des || a == pbe_rc2_128 || a == pbe_rc2_40 =>
      Kdf::Pkcs12(salt~, rounds~)
    a => raise Unsupported("encryption algorithm " + a)
  }
  { raw, alg: oid, kdf, cipher: None, iv: None, icv: 0, body: body.to_owned(), }
}

///|
/// Human-readable name for the encryption scheme.
pub fn Encrypted::name(self : Encrypted) -> String {
  match self.alg {
    a if a == pbES2 => "PBES2 " + cipher_name(self.cipher)
    a if a == pbe_3des => "pbeWithSHAAnd3-KeyTripleDES-CBC"
    a if a == pbe_2des => "pbeWithSHAAnd2-KeyTripleDES-CBC"
    a if a == pbe_rc2_128 => "pbeWithSHAAnd128BitRC2-CBC"
    a if a == pbe_rc2_40 => "pbeWithSHAAnd40BitRC2-CBC"
    a if a == pbe_md5_des => "pbeWithMD5AndDES-CBC"
    a if a == pbe_sha1_des => "pbeWithSHA1AndDES-CBC"
    a => a
  }
}

///|
/// Recover the PrivateKeyInfo these octets hold.
pub fn Encrypted::decrypt(
  self : Encrypted,
  passphrase~ : StringView,
) -> Bytes raise Refused {
  let (key, iv) = self.keys(passphrase~)
  self.open(key, iv) catch {
    Passphrase => raise Passphrase
    e => raise e
  }
}

///|
/// The `encryptionAlgorithm` field of this file, as DER.
pub fn Encrypted::algorithm(self : Encrypted) -> Bytes raise Refused {
  let seq = @asn1.only(self.raw) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  let items = seq.items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if items.length() != 2 {
    raise Malformed(
      "EncryptedPrivateKeyInfo is not an algorithm and a ciphertext",
    )
  }
  items[0].raw.to_owned()
}

///|
/// Decrypt `ciphertext` under an AlgorithmIdentifier that arrived on its own.
pub fn decrypt(
  alg : BytesView,
  ciphertext : BytesView,
  passphrase~ : StringView,
) -> Bytes raise Refused {
  let wrapped = @asn1.sequence([
    alg.to_owned(),
    @asn1.octet_string(ciphertext.to_owned()),
  ])
  Encrypted::parse(wrapped[:]).decrypt(passphrase~)
}

///|
fn Encrypted::keys(
  self : Encrypted,
  passphrase~ : StringView,
) -> (Bytes, Bytes) raise Refused {
  match self.kdf {
    Pbkdf2(salt~, rounds~, prf~, length~) => {
      let kind = prf_of(prf)
      let cipher = self.cipher.unwrap_or("")
      let want = match length {
        Some(n) => n
        None => cipher_key_size(cipher)
      }
      if length is Some(n) && n != cipher_key_size(cipher) {
        raise Malformed("a PBKDF2 key length that is not the cipher's own")
      }
      let key = pbkdf2(@utf8.encode(passphrase)[:], salt[:], rounds, want, kind)
      (key, self.iv.unwrap_or(b""))
    }
    Pkcs12(salt~, rounds~) => {
      let (size, _) = pbes1_shape(self.alg)
      let key = pkcs12_key(passphrase, salt[:], id=1, rounds~, len=size)
      let iv = pkcs12_key(
        passphrase,
        salt[:],
        id=2,
        rounds~,
        len=block_of(self.alg),
      )
      (key, iv)
    }
    Pbkdf1(salt~, rounds~, md5~) => {
      let derived = pbkdf1(
        @utf8.encode(passphrase)[:],
        salt[:],
        rounds,
        16,
        md5~,
      )
      (derived[:8].to_owned(), derived[8:16].to_owned())
    }
  }
}

///|
fn Encrypted::open(
  self : Encrypted,
  key : Bytes,
  iv : Bytes,
) -> Bytes raise Refused {
  match self.alg {
    a if a == pbES2 => {
      let cipher = self.cipher.unwrap_or("")
      match cipher {
        c if c == aes128_cbc || c == aes192_cbc || c == aes256_cbc =>
          cbc_decrypt(key[:], iv[:], self.body[:], 16, tdes=false)
        c if c == aaa_3des =>
          cbc_decrypt(key[:], iv[:], self.body[:], 8, tdes=true)
        c if c == aes128_gcm || c == aes192_gcm || c == aes256_gcm =>
          open_gcm(key[:], iv[:], self.body[:], self.icv)
        c => raise Unsupported("PBES2 cipher " + c)
      }
    }
    a if a == pbe_3des || a == pbe_2des =>
      cbc_decrypt(key[:], iv[:], self.body[:], 8, tdes=true)
    a if a == pbe_rc2_40 || a == pbe_rc2_128 => {
      let bits = if a == pbe_rc2_40 { 40 } else { 128 }
      rc2_cbc(key[:], iv[:], self.body[:], bits, decrypt=true)
    }
    a if a == pbe_md5_des || a == pbe_sha1_des =>
      cbc_decrypt(key[:], iv[:], self.body[:], 8, tdes=false)
    a => raise Unsupported("encryption algorithm " + a)
  }
}

///|
fn oid_der(dotted : String) -> Bytes raise Refused {
  let arcs : Array[Int32] = []
  let mut value = 0
  let mut digits = 0
  for c in dotted {
    match c {
      '0'..<='9' => {
        value = value * 10 + (c.to_int() - '0'.to_int())
        digits = digits + 1
        if value > 2_000_000_000 {
          raise Malformed("OID arc over 32 bits")
        }
      }
      '.' => {
        if digits == 0 {
          raise Malformed("OID has an empty arc")
        }
        arcs.push(value)
        value = 0
        digits = 0
      }
      _ => raise Malformed("OID has a character that is not a digit")
    }
  }
  if digits == 0 {
    raise Malformed("OID has an empty arc")
  }
  arcs.push(value)
  if arcs.length() < 2 {
    raise Malformed("OID has fewer than two arcs")
  }
  @asn1.oid(arcs)
}

///|
fn magnitude(n : Int32) -> Bytes {
  let digits : Array[Byte] = []
  let mut m = n
  if m == 0 {
    digits.push(b'\x00')
  }
  while m > 0 {
    digits.push((m % 256).to_byte())
    m = m / 256
  }
  let out = Buffer()
  for i in 0..<digits.length() {
    out.write_byte(digits[digits.length() - 1 - i])
  }
  out.to_bytes()
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Kdf with Eq::{equal, not_equal}

///|
pub extend Kdf with Debug::{to_repr}

///|
pub extend Encrypted with Eq::{equal, not_equal}

///|
pub extend Encrypted with Debug::{to_repr}
