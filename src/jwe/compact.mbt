// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
pub fn encrypt(
  plain : BytesView,
  key~ : Key,
  alg~ : Alg,
  enc~ : Enc,
  cek? : Bytes,
  iv~ : BytesView,
  seed~ : BytesView = b"",
  header~ : Map[String, Json] = Map([]),
  salt? : Bytes,
  count? : Int32,
  wrap_iv? : Bytes,
  ephemeral? : Bytes,
  compress~ : Bool = false,
  policy~ : Policy = policy,
) -> String raise Refused {
  let recipient : Recipient = {
    ..Recipient::new(alg, key),
    header,
    cek,
    salt,
    count,
    iv: wrap_iv,
    ephemeral,
    seed: if seed.length() > 0 {
      Some(seed.to_owned())
    } else {
      None
    },
  }
  seal_compact(plain, enc~, recipient~, iv~, compress~, policy~)
}

///|
pub fn seal_compact(
  plain : BytesView,
  enc~ : Enc,
  recipient~ : Recipient,
  iv~ : BytesView,
  compress~ : Bool = false,
  policy~ : Policy = policy,
) -> String raise Refused {
  if iv.length() != enc.iv_size() {
    raise Malformed(
      "an IV of \{iv.length()} octets for " +
      enc.name() +
      ", which wants \{enc.iv_size()}",
    )
  }
  let (content_key, wrapped, parameters) = seal_recipient(
    enc, recipient, policy,
  )
  let fields : Map[String, Json] = Map([])
  fields["alg"] = Json::string(recipient.alg.name())
  for name, value in recipient.header {
    if name == "kid" {
      fields[name] = value
    }
  }
  for name, value in parameters {
    fields[name] = value
  }
  for name, value in recipient.header {
    if name != "kid" && name != "alg" && name != "enc" && name != "zip" {
      fields[name] = value
    }
  }
  fields["enc"] = Json::string(enc.name())
  if compress {
    fields["zip"] = Json::string("DEF")
  }
  let text = @json.dumps(Json::object(fields))
  let head = b64(@utf8.encode(text))
  let body = if compress { squeeze(plain) } else { plain.to_owned() }
  let (cipher, tag) = content_seal(
    enc,
    content_key,
    iv,
    body[:],
    @utf8.encode(head),
  )
  head +
  "." +
  b64(wrapped) +
  "." +
  b64(iv.to_owned()) +
  "." +
  b64(cipher) +
  "." +
  b64(tag)
}

///|
pub fn decrypt(
  text : StringView,
  key~ : Identity,
  alg~ : Alg,
  enc~ : Enc,
  policy~ : Policy = policy,
) -> Bytes raise Refused {
  let parts = split(text)
  let (head, wrapped, iv, cipher, tag) = match parts {
    [h, w, i, c, t] => (h, w, i, c, t)
    _ => raise Malformed("a compact JWE is five dot-separated parts")
  }
  let fields = object_of(b64_decode(head), "header")
  let named = named_alg(fields)
  let content = named_enc(fields)
  if named != alg {
    raise Malformed("the token is " + named.name() + ", not " + alg.name())
  }
  if content != enc {
    raise Malformed("the token is " + content.name() + ", not " + enc.name())
  }
  let content_key = open_recipient(
    enc,
    alg,
    key,
    b64_decode(wrapped),
    fields,
    policy,
  )
  let plain = content_open(
    enc,
    content_key,
    b64_decode(iv),
    b64_decode(cipher),
    b64_decode(tag),
    @utf8.encode(head),
  )
  match fields.get("zip") {
    Some(_) => loosen(plain, fields, limit=policy.max_decompressed_bytes)
    None => plain
  }
}
