// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn open_encrypted_data(
  v : BytesView,
  passphrase~ : StringView,
) -> Bytes raise Refused {
  let seq = only(v)
  if seq.tag != 0x30 {
    raise Malformed("EncryptedData is not a SEQUENCE")
  }
  let items = fields(seq)
  if items.length() != 2 {
    raise Malformed("EncryptedData is not a version and its content")
  }
  if integer(items[0]) != 0 {
    raise Malformed("EncryptedData version is not 0")
  }
  let info = fields(items[1])
  if info.length() != 3 || info[0].tag != 0x06 || info[2].tag != 0x80 {
    raise Malformed(
      "EncryptedContentInfo is not a type, an algorithm and a ciphertext",
    )
  }
  if oid_of(info[0]) != dotted(oid_data) {
    raise Unsupported("encrypted content of type " + oid_of(info[0]))
  }
  @pbe.decrypt(info[1].raw, info[2].value, passphrase~) catch {
    @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
    @pbe.Passphrase => raise Passphrase
  }
}

///|
fn read_safe_contents(
  plain : BytesView,
  passphrase~ : StringView,
) -> (Array[Bytes], Bytes?) raise Refused {
  let seq = only(plain)
  if seq.tag != 0x30 {
    raise Malformed("SafeContents is not a SEQUENCE")
  }
  let certs : Array[Bytes] = []
  let mut key : Bytes? = None
  for bag in fields(seq) {
    if bag.tag != 0x30 {
      raise Malformed("SafeBag is not a SEQUENCE")
    }
    let parts = fields(bag)
    if parts.length() < 2 || parts[0].tag != 0x06 || parts[1].tag != 0xa0 {
      raise Malformed("SafeBag is not a type and a [0] value")
    }
    let id = oid_of(parts[0])
    let value = parts[1].value
    if id == dotted(oid_key_bag) {
      if key is None {
        key = Some(only(value).raw.to_owned())
      }
    } else if id == dotted(oid_shrouded_key_bag) {
      let plain_key = @pbe.Encrypted::parse(value).decrypt(passphrase~) catch {
        @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
        @pbe.Passphrase => raise Passphrase
      }
      if key is None {
        key = Some(plain_key)
      }
    } else if id == dotted(oid_cert_bag) {
      certs.push(read_cert_bag(value))
    } else {
      raise Unsupported("SafeBag of type " + id)
    }
  }
  (certs, key)
}

///|
fn read_cert_bag(v : BytesView) -> Bytes raise Refused {
  let seq = only(v)
  if seq.tag != 0x30 {
    raise Malformed("CertBag is not a SEQUENCE")
  }
  let parts = fields(seq)
  if parts.length() != 2 || parts[0].tag != 0x06 || parts[1].tag != 0xa0 {
    raise Malformed("CertBag is not a type and a [0] value")
  }
  if oid_of(parts[0]) != dotted(oid_x509_certificate) {
    raise Unsupported("CertBag of type " + oid_of(parts[0]))
  }
  let inner = only(parts[1].value)
  if inner.tag != 0x04 {
    raise Malformed("CertBag value is not an OCTET STRING")
  }
  octets(inner).to_owned()
}
