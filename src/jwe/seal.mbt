// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn seal_recipient(
  enc : Enc,
  recipient : Recipient,
  policy : Policy,
) -> (Bytes, Bytes, Map[String, Json]) raise Refused {
  let alg = recipient.alg
  if !policy.allows(alg) {
    raise Unsupported(alg.refusal_reason())
  }
  if alg.derives() && recipient.cek is Some(_) {
    raise Malformed(
      alg.name() + " derives the content key; there is none to give",
    )
  }
  let parameters : Map[String, Json] = Map([])
  let content_key = match alg {
    Dir => {
      guard recipient.key is Shared(k) else {
        raise Malformed("dir needs a shared key")
      }
      if k.length() != enc.key_size() {
        raise Malformed("a shared key of the wrong length for " + enc.name())
      }
      k
    }
    EcdhEs => agree_and_derive(recipient, alg, enc, enc.key_size(), parameters)
    _ => given_content_key(recipient, enc)
  }
  let wrapped = match alg {
    Dir | EcdhEs => b""
    A128Kw | A192Kw | A256Kw => {
      guard recipient.key is Shared(k) else {
        raise Malformed(alg.name() + " needs a shared key")
      }
      expect_size(k, alg.key_size(enc), alg)
      wrap(k[:], content_key[:])
    }
    A128GcmKw | A192GcmKw | A256GcmKw => {
      guard recipient.key is Shared(k) else {
        raise Malformed(alg.name() + " needs a shared key")
      }
      expect_size(k, alg.key_size(enc), alg)
      guard recipient.iv is Some(nonce) else {
        raise Malformed(alg.name() + " needs a nonce for its wrap")
      }
      let (cipher, tag) = gcm_kw_wrap(k[:], content_key[:], nonce[:])
      parameters["tag"] = Json::string(b64(tag))
      parameters["iv"] = Json::string(b64(nonce))
      cipher
    }
    Rsa1_5 | RsaOaep | RsaOaep256 => {
      guard recipient.key is Rsa(k) else {
        raise Malformed(alg.name() + " needs an RSA key")
      }
      guard recipient.seed is Some(seed) else {
        raise Malformed(alg.name() + " needs a seed for its padding")
      }
      rsa_wrap(alg, k, content_key[:], seed[:])
    }
    EcdhEsA128Kw | EcdhEsA192Kw | EcdhEsA256Kw => {
      let kek = agree_and_derive(
        recipient,
        alg,
        enc,
        alg.key_size(enc),
        parameters,
      )
      wrap(kek[:], content_key[:])
    }
    Pbes2Hs256A128Kw | Pbes2Hs384A192Kw | Pbes2Hs512A256Kw => {
      guard recipient.key is Password(password) else {
        raise Malformed(alg.name() + " needs a password")
      }
      guard recipient.salt is Some(salt) else {
        raise Malformed(alg.name() + " needs a salt")
      }
      guard recipient.count is Some(count) else {
        raise Malformed(alg.name() + " needs an iteration count")
      }
      let kek = pbes2_kek(alg, password[:], salt[:], count)
      parameters["p2s"] = Json::string(b64(salt))
      parameters["p2c"] = Json::number(
        count.to_double(),
        repr=count.to_string(),
      )
      wrap(kek[:], content_key[:])
    }
  }
  (content_key, wrapped, parameters)
}

///|
fn open_recipient(
  enc : Enc,
  alg : Alg,
  identity : Identity,
  wrapped : BytesView,
  header : Map[String, Json],
  policy : Policy,
) -> Bytes raise Refused {
  if !policy.allows(alg) {
    raise Unsupported(alg.refusal_reason())
  }
  let key = match alg {
    Dir => {
      guard identity is Shared(k) else {
        raise Malformed("dir needs a shared key")
      }
      if k.length() != enc.key_size() {
        raise Malformed("a shared key of the wrong length for " + enc.name())
      }
      k
    }
    EcdhEs => agree_and_recover(enc, alg, identity, enc.key_size(), header)
    A128Kw | A192Kw | A256Kw => {
      guard identity is Shared(k) else {
        raise Malformed(alg.name() + " needs a shared key")
      }
      expect_size(k, alg.key_size(enc), alg)
      unwrap(k[:], wrapped) catch {
        _ => raise Key
      }
    }
    A128GcmKw | A192GcmKw | A256GcmKw => {
      guard identity is Shared(k) else {
        raise Malformed(alg.name() + " needs a shared key")
      }
      expect_size(k, alg.key_size(enc), alg)
      let nonce = match header.get("iv") {
        Some(String(text)) => unwrap_b64(text)
        _ => raise Malformed(alg.name() + " says no nonce")
      }
      let tag = match header.get("tag") {
        Some(String(text)) => unwrap_b64(text)
        _ => raise Malformed(alg.name() + " says no tag")
      }
      gcm_kw_unwrap(k[:], wrapped, tag[:], nonce[:])
    }
    Rsa1_5 | RsaOaep | RsaOaep256 => {
      guard identity is Rsa(k) else {
        raise Malformed(alg.name() + " needs an RSA key")
      }
      rsa_unwrap(alg, k, wrapped)
    }
    EcdhEsA128Kw | EcdhEsA192Kw | EcdhEsA256Kw => {
      let kek = agree_and_recover(enc, alg, identity, alg.key_size(enc), header)
      unwrap(kek[:], wrapped) catch {
        _ => raise Key
      }
    }
    Pbes2Hs256A128Kw | Pbes2Hs384A192Kw | Pbes2Hs512A256Kw => {
      guard identity is Password(password) else {
        raise Malformed(alg.name() + " needs a password")
      }
      let salt = match header.get("p2s") {
        Some(String(text)) => unwrap_b64(text)
        _ => raise Malformed(alg.name() + " says no salt")
      }
      let count = match header.get("p2c") {
        Some(Number(value, ..)) => value.to_int()
        _ => raise Malformed(alg.name() + " says no iteration count")
      }
      let kek = pbes2_kek(alg, password[:], salt[:], count)
      unwrap(kek[:], wrapped) catch {
        _ => raise Key
      }
    }
  }
  if key.length() != enc.key_size() {
    raise Key
  }
  key
}

///|
fn given_content_key(recipient : Recipient, enc : Enc) -> Bytes raise Refused {
  match recipient.cek {
    Some(cek) =>
      if cek.length() != enc.key_size() {
        raise Malformed("a content key of the wrong length for " + enc.name())
      } else {
        cek
      }
    None =>
      raise Malformed("a content key is needed under " + recipient.alg.name())
  }
}

///|
fn expect_size(key : BytesView, want : Int32, alg : Alg) -> Unit raise Refused {
  if key.length() != want {
    raise Malformed(
      "a \{alg.name()} key is \{want} octets, not \{key.length()}",
    )
  }
}

///|
fn agree_and_derive(
  recipient : Recipient,
  alg : Alg,
  enc : Enc,
  len : Int32,
  parameters : Map[String, Json],
) -> Bytes raise Refused {
  guard recipient.key is Agreement(curve, point) else {
    raise Malformed(alg.name() + " needs an elliptic-curve public key")
  }
  guard recipient.ephemeral is Some(scalar) else {
    raise Malformed(alg.name() + " needs an ephemeral key")
  }
  let z = agree(scalar[:], point, curve)
  parameters["epk"] = Json::object(epk_of(scalar[:], curve))
  let apu = party_info(recipient.header, "apu")
  let apv = party_info(recipient.header, "apv")
  let algid = if alg is EcdhEs { enc.name() } else { alg.name() }
  concat_key(z[:], algid[:], apu[:], apv[:], len * 8)
}

///|
fn agree_and_recover(
  enc : Enc,
  alg : Alg,
  identity : Identity,
  len : Int32,
  header : Map[String, Json],
) -> Bytes raise Refused {
  guard identity is Agreement(curve, scalar) else {
    raise Malformed(alg.name() + " needs an elliptic-curve private key")
  }
  let epk = match header.get("epk") {
    Some(Object(fields)) => fields
    _ => raise Malformed(alg.name() + " says no ephemeral key")
  }
  let (theirs, point) = point_of_epk(epk)
  if theirs != curve {
    raise Malformed("an ephemeral key on another curve")
  }
  let z = agree(scalar[:], point[:], curve)
  let apu = party_info(header, "apu")
  let apv = party_info(header, "apv")
  let algid = if alg is EcdhEs { enc.name() } else { alg.name() }
  concat_key(z[:], algid[:], apu[:], apv[:], len * 8)
}

///|
fn content_seal(
  enc : Enc,
  cek : Bytes,
  iv : BytesView,
  plain : BytesView,
  aad : BytesView,
) -> (Bytes, Bytes) raise Refused {
  match enc {
    A128Gcm | A192Gcm | A256Gcm => {
      let cipher = @aes.Cipher::new(cek[:]) catch {
        _ => raise Malformed("an AES key of the wrong length")
      }
      let gcm = @gcm.Gcm::new(cipher, tag=16) catch {
        _ => raise Malformed("GCM refused the parameters")
      }
      let whole = gcm.seal(nonce=iv, plain~, aad~)
      let cut = whole.length() - 16
      (whole[:cut].to_owned(), whole[cut:].to_owned())
    }
    _ => {
      let half = cek.length() / 2
      let mac_key = cek[0:half]
      let cipher = @aes.Cipher::new(cek[half:]) catch {
        _ => raise Malformed("an AES key of the wrong length")
      }
      let body = cbc_encrypt(cipher, iv, plain)
      let tag = cbc_tag(enc, mac_key, aad, iv, body[:])
      (body, tag)
    }
  }
}

///|
fn content_open(
  enc : Enc,
  cek : Bytes,
  iv : BytesView,
  cipher : BytesView,
  tag : BytesView,
  aad : BytesView,
) -> Bytes raise Refused {
  if tag.length() != enc.tag_size() {
    raise Malformed("a tag of the wrong length for " + enc.name())
  }
  if iv.length() != enc.iv_size() {
    raise Malformed("an IV of the wrong length for " + enc.name())
  }
  match enc {
    A128Gcm | A192Gcm | A256Gcm => {
      let cipher_block = @aes.Cipher::new(cek[:]) catch {
        _ => raise Malformed("an AES key of the wrong length")
      }
      let gcm = @gcm.Gcm::new(cipher_block, tag=16) catch {
        _ => raise Malformed("GCM refused the parameters")
      }
      let joined = Buffer()
      joined.write_bytesview(cipher)
      joined.write_bytesview(tag)
      gcm.open(nonce=iv, cipher=joined.to_bytes()[:], aad~) catch {
        _ => raise Key
      }
    }
    _ => {
      let half = cek.length() / 2
      let want = cbc_tag(enc, cek[0:half], aad, iv, cipher)
      if !same(want[:], tag) {
        raise Key
      }
      let cipher_block = @aes.Cipher::new(cek[half:]) catch {
        _ => raise Malformed("an AES key of the wrong length")
      }
      cbc_decrypt(cipher_block, iv, cipher)
    }
  }
}
