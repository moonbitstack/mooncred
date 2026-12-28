// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Compact JWS serialization (RFC 7515 §7.1, RFC 7797).

///|
/// Sign octets into the compact JWS serialisation.
pub fn sign_bytes(
  payload : BytesView,
  alg : Alg,
  key : &@spec.Signer,
  b64~ : Bool = true,
  typ? : String,
  extra~ : Map[String, Json] = Map([]),
  detached~ : Bool = false,
) -> String raise Refused {
  for name, _ in extra {
    if name == "alg" || name == "b64" || name == "crit" || name == "typ" {
      raise Shape("\{name} is written by the signer, not by the caller")
    }
  }
  let head : Map[String, Json] = Map([])
  head["alg"] = Json::string(alg.name())
  match typ {
    Some(kind) => head["typ"] = Json::string(kind)
    None => ()
  }
  for name, value in extra {
    head[name] = value
  }
  if !b64 {
    head["b64"] = Json::boolean(false)
    head["crit"] = Json::array([Json::string("b64")])
  }
  let encoded_head = b64_of(@utf8.encode(@json.dumps(Json::object(head)))[:])
  let made = key.sign(signing_input(encoded_head, payload, b64))
  let carried = if detached { "" } else { payload_text(payload, b64) }
  encoded_head + "." + carried + "." + b64_of(made[:])
}

///|
/// Verify a compact JWS and return its payload octets.
pub fn verify_bytes(
  token : StringView,
  alg : Alg,
  key : &@spec.Verifier,
  b64~ : Bool = true,
  payload? : Bytes,
) -> Bytes raise Refused {
  let (first, second) = dots(token)
  let head = object(token[0:first], "header")
  let named = match head.get("alg") {
    Some(String(name)) => name
    _ => raise Shape("the header names no algorithm")
  }
  let encoded = b64_of_header(head)
  if named != alg.name() {
    raise Algorithm(want=alg.name(), got=named)
  }
  if encoded != b64 {
    raise Encoding(want=b64, got=encoded)
  }
  let carried = match payload {
    Some(given) => given
    None =>
      if b64 {
        unwrap(token[first + 1:second], "payload")
      } else {
        @utf8.encode(token[first + 1:second])
      }
  }
  let given = unwrap(token[second + 1:], "signature")
  if !key.verify(
      signing_input(token[0:first].to_owned(), carried[:], b64),
      given[:],
    ) {
    raise Signature
  }
  carried
}

///|
fn payload_text(payload : BytesView, b64 : Bool) -> String raise Refused {
  if b64 {
    return b64_of(payload)
  }
  for i in 0..<payload.length() {
    let octet = payload[i].to_int()
    if octet == 0x2E {
      raise Shape("an unencoded payload cannot contain a dot")
    }
    if octet >= 0x80 {
      raise Shape("an unencoded payload in the compact form is ASCII")
    }
  }
  @utf8.decode(payload) catch {
    _ => raise Shape("an unencoded payload is not text")
  }
}

///|
fn dots(token : StringView) -> (Int32, Int32) raise Refused {
  let mut first = -1
  let mut second = -1
  let mut count = 0
  for i in 0..<token.length() {
    if token.at(i).to_int() == 0x2E {
      count += 1
      if first < 0 {
        first = i
      } else if second < 0 {
        second = i
      }
    }
  }
  if count != 2 || first == 0 || second == token.length() - 1 {
    raise Shape("a compact JWS is three dot-separated segments")
  }
  (first, second)
}
