// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn pbkdf2_params(v : BytesView) -> Kdf raise Refused {
  let seq = @asn1.only(v) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if seq.tag != 0x30 {
    raise Malformed("PBKDF2-params is not a SEQUENCE")
  }
  let items = seq.items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if items.length() == 0 || items.length() > 4 {
    raise Malformed("PBKDF2-params has the wrong number of fields")
  }
  if items[0].tag != 0x04 {
    raise Unsupported("PBKDF2 with a salt the key agreement supplies")
  }
  let salt = items[0].octets() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  let mut rounds = 0
  let mut length : Int32? = None
  let mut prf = "1.2.840.113549.2.7"
  for i = 1; i < items.length(); i = i + 1 {
    match items[i].tag {
      0x02 => {
        let n = items[i].int() catch {
          @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
        }
        if n < (1 : BigInt) || n > (100_000_000 : BigInt) {
          raise Malformed("PBKDF2 parameter out of range")
        }
        if length is None && rounds == 0 {
          rounds = n.to_int()
        } else {
          length = Some(n.to_int())
        }
      }
      0x30 => {
        let alg = items[i].items() catch {
          @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
        }
        if alg.length() == 0 {
          raise Malformed("PBKDF2 prf is not an algorithm identifier")
        }
        prf = alg[0].oid() catch {
          @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
        }
      }
      _ => raise Malformed("unexpected field in PBKDF2-params")
    }
  }
  if rounds == 0 {
    raise Malformed("PBKDF2 without a round count")
  }
  if salt.length() == 0 {
    raise Malformed("PBKDF2 without a salt")
  }
  Kdf::Pbkdf2(salt=salt.to_owned(), rounds~, prf~, length~)
}

///|
fn pbes2_params(v : BytesView) -> (Kdf, String, Bytes, Int32) raise Refused {
  let seq = @asn1.only(v) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if seq.tag != 0x30 {
    raise Malformed("PBES2-params is not a SEQUENCE")
  }
  let items = seq.items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if items.length() != 2 {
    raise Malformed("PBES2-params is not a KDF and a cipher")
  }
  let kdf_seq = items[0].items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if kdf_seq.length() != 2 || kdf_seq[0].tag != 0x06 {
    raise Malformed("PBES2 key derivation is not an OID and its parameters")
  }
  let kdf_oid = kdf_seq[0].oid() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if kdf_oid != pbkdf2_oid {
    raise Unsupported("key derivation function " + kdf_oid)
  }
  let kdf = pbkdf2_params(kdf_seq[1].raw)
  let enc = items[1].items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if enc.length() == 0 || enc.length() > 2 || enc[0].tag != 0x06 {
    raise Malformed("PBES2 cipher is not an OID and its parameters")
  }
  let cipher = enc[0].oid() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if enc.length() != 2 {
    raise Malformed("PBES2 cipher " + cipher + " without parameters")
  }
  let (iv, icv) = match cipher {
    c if c == aes128_gcm || c == aes192_gcm || c == aes256_gcm =>
      gcm_params(enc[1])
    c if c == aes128_cbc || c == aes192_cbc || c == aes256_cbc || c == aaa_3des => {
      let iv = enc[1].octets() catch {
        @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
      }
      (iv.to_owned(), 0)
    }
    c => raise Unsupported("PBES2 cipher " + c)
  }
  (kdf, cipher, iv, icv)
}

///|
fn gcm_params(t : @asn1.Tlv) -> (Bytes, Int32) raise Refused {
  if t.tag != 0x30 {
    raise Malformed("GCMParameters is not a SEQUENCE")
  }
  let items = t.items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if items.length() == 0 || items.length() > 2 {
    raise Malformed("GCMParameters is not a nonce and a tag length")
  }
  let nonce = items[0].octets() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  let mut icv = 12
  if items.length() == 2 {
    let n = items[1].int() catch {
      @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
    }
    if n < (12 : BigInt) || n > (16 : BigInt) {
      raise Malformed("a GCM tag length outside 12..16 octets")
    }
    icv = n.to_int()
  }
  (nonce.to_owned(), icv)
}

///|
fn cipher_name(cipher : String?) -> String {
  match cipher {
    Some(c) if c == aes128_cbc => "AES-128-CBC"
    Some(c) if c == aes192_cbc => "AES-192-CBC"
    Some(c) if c == aes256_cbc => "AES-256-CBC"
    Some(c) if c == aes128_gcm => "AES-128-GCM"
    Some(c) if c == aes192_gcm => "AES-192-GCM"
    Some(c) if c == aes256_gcm => "AES-256-GCM"
    Some(c) if c == aaa_3des => "triple DES-CBC"
    Some(c) => c
    None => "no cipher"
  }
}

///|
fn cipher_key_size(cipher : String) -> Int32 raise Refused {
  match cipher {
    c if c == aes128_cbc || c == aes128_gcm => 16
    c if c == aes192_cbc || c == aes192_gcm => 24
    c if c == aes256_cbc || c == aes256_gcm => 32
    c if c == aaa_3des => 24
    c => raise Unsupported("cipher " + c)
  }
}

///|
fn open_gcm(
  key : BytesView,
  nonce : BytesView,
  cipher : BytesView,
  icv : Int32,
) -> Bytes raise Refused {
  let block = @aes.Cipher::new(key) catch {
    _ => raise Malformed("an AES key of the wrong length")
  }
  let gcm = @gcm.Gcm::new(block, tag=icv) catch {
    _ => raise Malformed("a GCM tag length this cipher refuses")
  }
  gcm.open(nonce~, cipher~, aad=b"") catch {
    _ => raise Passphrase
  }
}

///|
fn seal_gcm(
  key : BytesView,
  nonce : BytesView,
  plain : BytesView,
  icv : Int32,
) -> Bytes raise Refused {
  let block = @aes.Cipher::new(key) catch {
    _ => raise Malformed("an AES key of the wrong length")
  }
  let gcm = @gcm.Gcm::new(block, tag=icv) catch {
    _ => raise Malformed("a GCM tag length this cipher refuses")
  }
  gcm.seal(nonce~, plain~, aad=b"")
}

///|
/// Encrypt a PrivateKeyInfo under a passphrase.
pub fn encrypt(
  plain : BytesView,
  passphrase~ : StringView,
  salt~ : BytesView,
  iv~ : BytesView,
  scheme~ : Scheme = Aes256Cbc,
  rounds~ : Int32 = 100_000,
) -> Bytes raise Refused {
  match scheme {
    LegacyTripleDes | LegacyRc2 => {
      if rounds < 1 {
        raise Malformed("a round count below one")
      }
      let alg = if scheme is LegacyTripleDes { pbe_3des } else { pbe_rc2_40 }
      let (size, bits) = pbes1_shape(alg)
      let key = pkcs12_key(passphrase, salt, id=1, rounds~, len=size)
      let actual = pkcs12_key(passphrase, salt, id=2, rounds~, len=8)
      let body = if scheme is LegacyTripleDes {
        cbc_encrypt(key[:], actual[:], plain, 8, tdes=true)
      } else {
        rc2_cbc(key[:], actual[:], plain, bits, decrypt=false)
      }
      let params = @asn1.sequence([
        @asn1.octet_string(salt.to_owned()),
        @asn1.integer(magnitude(rounds)),
      ])
      return @asn1.sequence([
        @asn1.sequence([oid_der(alg), params]),
        @asn1.octet_string(body),
      ])
    }
    _ => ()
  }
  let cipher = match scheme {
    Aes128Cbc => aes128_cbc
    Aes192Cbc => aes192_cbc
    Aes256Cbc => aes256_cbc
    Aes128Gcm => aes128_gcm
    Aes192Gcm => aes192_gcm
    Aes256Gcm => aes256_gcm
    TripleDesCbc => aaa_3des
    _ => raise Unsupported("scheme")
  }
  let size = cipher_key_size(cipher)
  let kind = Prf::Sha256
  let key = pbkdf2(@utf8.encode(passphrase)[:], salt, rounds, size, kind)
  let body = match scheme {
    TripleDesCbc => cbc_encrypt(key[:], iv, plain, 8, tdes=true)
    Aes128Gcm | Aes192Gcm | Aes256Gcm => seal_gcm(key[:], iv, plain, 16)
    _ => cbc_encrypt(key[:], iv, plain, 16, tdes=false)
  }
  let cipher_params = match scheme {
    Aes128Gcm | Aes192Gcm | Aes256Gcm =>
      @asn1.sequence([
        @asn1.octet_string(iv.to_owned()),
        @asn1.integer(magnitude(16)),
      ])
    _ => @asn1.octet_string(iv.to_owned())
  }
  let kdf_params = @asn1.sequence([
    @asn1.octet_string(salt.to_owned()),
    @asn1.integer(magnitude(rounds)),
    @asn1.sequence([oid_der(prf_oid(kind))]),
  ])
  let params = @asn1.sequence([
    @asn1.sequence([oid_der(pbkdf2_oid), kdf_params]),
    @asn1.sequence([oid_der(cipher), cipher_params]),
  ])
  @asn1.sequence([
    @asn1.sequence([oid_der(pbES2), params]),
    @asn1.octet_string(body),
  ])
}
