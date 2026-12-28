// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn cbc_encrypt(
  cipher : @aes.Cipher,
  iv : BytesView,
  plain : BytesView,
) -> Bytes raise Refused {
  if iv.length() != 16 {
    raise Malformed("an IV of \{iv.length()} octets for a sixteen-octet block")
  }
  let pad = 16 - plain.length() % 16
  let body = Buffer()
  body.write_bytesview(plain)
  for _ in 0..<pad {
    body.write_byte(pad.to_byte())
  }
  let padded = body.to_bytes()
  let out = Buffer()
  let mut chain = iv.to_owned()
  let mut off = 0
  while off < padded.length() {
    let block = Buffer()
    for i in 0..<16 {
      block.write_byte((padded[off + i].to_int() ^ chain[i].to_int()).to_byte())
    }
    let packed = cipher.encrypt(block.to_bytes()[:])
    out.write_bytesview(packed[:])
    chain = packed
    off = off + 16
  }
  out.to_bytes()
}

///|
fn cbc_decrypt(
  cipher : @aes.Cipher,
  iv : BytesView,
  body : BytesView,
) -> Bytes raise Refused {
  if body.length() == 0 || body.length() % 16 != 0 {
    raise Malformed("a ciphertext that is not a run of whole blocks")
  }
  if iv.length() != 16 {
    raise Malformed("an IV of \{iv.length()} octets for a sixteen-octet block")
  }
  let out = Buffer()
  let mut chain = iv.to_owned()
  let mut off = 0
  while off < body.length() {
    let block = body[off:off + 16]
    let opened = cipher.decrypt(block)
    for i in 0..<16 {
      out.write_byte((opened[i].to_int() ^ chain[i].to_int()).to_byte())
    }
    chain = block.to_owned()
    off = off + 16
  }
  let padded = out.to_bytes()
  let pad = padded[padded.length() - 1].to_int()
  if pad < 1 || pad > 16 {
    raise Key
  }
  for i in 1..<=pad {
    if padded[padded.length() - i].to_int() != pad {
      raise Key
    }
  }
  padded[:padded.length() - pad].to_owned()
}

///|
fn cbc_tag(
  enc : Enc,
  mac_key : BytesView,
  aad : BytesView,
  iv : BytesView,
  body : BytesView,
) -> Bytes {
  let h = @hmac.Hmac::new(mac_key, () => hasher(enc))
  h.write(aad)
  h.write(iv)
  h.write(body)
  let bits = aad.length().to_int64() * 8L
  let length = Buffer()
  let mut i = 7
  while i >= 0 {
    length.write_byte(((bits >> (i * 8)) & 0xffL).to_byte())
    i = i - 1
  }
  h.write(length.to_bytes()[:])
  let full = h.finish()
  full[:enc.tag_size()].to_owned()
}

///|
fn hasher(enc : Enc) -> &@spec.Hash {
  match enc {
    A128CbcHs256 => (@sha2.Hasher::new(kind=Sha256) : &@spec.Hash)
    A192CbcHs384 => (@sha2.Hasher::new(kind=Sha384) : &@spec.Hash)
    A256CbcHs512 => (@sha2.Hasher::new(kind=Sha512) : &@spec.Hash)
    _ => (@sha2.Hasher::new(kind=Sha256) : &@spec.Hash)
  }
}
