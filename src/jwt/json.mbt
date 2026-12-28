// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// JWS JSON serializations: general and flattened (RFC 7515 §7.2).

///|
pub(all) struct Check {
  alg : Alg
  key : &@spec.Verifier
}

///|
pub fn Check::new(alg : Alg, key : &@spec.Verifier) -> Check {
  { alg, key, }
}

///|
pub(all) struct Verified {
  payload : Bytes
  index : Int32
  header : Map[String, Json]
}

///|
pub fn Message::json(self : Message) -> Json raise Refused {
  let signatures : Array[Json] = []
  for one in self.signatures {
    let entry : Map[String, Json] = Map([])
    match one.signed {
      Some(text) => entry["protected"] = Json::string(text)
      None => ()
    }
    match one.header {
      Some(fields) => entry["header"] = Json::object(fields)
      None => ()
    }
    entry["signature"] = Json::string(one.signature)
    signatures.push(Json::object(entry))
  }
  let out : Map[String, Json] = Map([])
  match payload_member(self) {
    Some(value) => out["payload"] = value
    None => ()
  }
  out["signatures"] = Json::array(signatures)
  Json::object(out)
}

///|
pub fn Message::flattened(self : Message) -> Json raise Refused {
  guard self.signatures.length() == 1 else {
    raise Shape("the flattened serialisation carries exactly one signature")
  }
  let one = self.signatures[0]
  let out : Map[String, Json] = Map([])
  match payload_member(self) {
    Some(value) => out["payload"] = value
    None => ()
  }
  match one.signed {
    Some(text) => out["protected"] = Json::string(text)
    None => ()
  }
  match one.header {
    Some(fields) => out["header"] = Json::object(fields)
    None => ()
  }
  out["signature"] = Json::string(one.signature)
  Json::object(out)
}

///|
pub fn verify_json(
  text : StringView,
  checks~ : Array[Check],
  payload? : Bytes,
) -> Verified raise Refused {
  let members = document(text)
  let entries = signatures_of(members)
  let carried = payload_of(members)
  let octets = match (carried, payload) {
    (Some((octets, _)), None) => octets
    (None, Some(given)) => given
    (None, None) =>
      raise Shape("the message carries no payload and none was given")
    (Some(_), Some(_)) =>
      raise Shape("the message carries a payload and one was given beside it")
  }
  let encoded = match carried {
    Some((_, encoded)) => encoded
    None => encoded_of(entries[0])
  }
  let mut at = 0
  for one in entries {
    let (_, merged) = headers_of(one)
    let named = algorithm_of(merged)
    let says = encoded_of(one)
    if says != encoded {
      raise Encoding(want=encoded, got=says)
    }
    for check in checks {
      if check.alg.name() == named {
        let input = signing_input(
          match one.signed {
            Some(encoded_head) => encoded_head
            None => ""
          },
          octets[:],
          encoded,
        )
        let given = unwrap(one.signature[:], "signature")
        if check.key.verify(input, given[:]) {
          return { payload: octets, index: at, header: merged, }
        }
      }
    }
    at += 1
  }
  raise Signature
}

///|
pub fn message(text : StringView) -> Message raise Refused {
  let members = document(text)
  let entries = signatures_of(members)
  let carried = payload_of(members)
  let payload = match carried {
    Some((octets, _)) => Some(octets)
    None => None
  }
  let encoded = match carried {
    Some((_, encoded)) => encoded
    None => encoded_of(entries[0])
  }
  { payload, signatures: entries, encoded, }
}

///|
fn signatures_of(members : Map[String, Json]) -> Array[Signature] raise Refused {
  let out : Array[Signature] = []
  match members.get("signatures") {
    Some(Array(items)) =>
      for item in items {
        out.push(signature_of(item))
      }
    Some(_) => raise Shape("signatures is an array")
    None =>
      match members.get("signature") {
        Some(_) => out.push(signature_of(Json::object(members)))
        None =>
          raise Shape("a JWS JSON serialisation has signatures or a signature")
      }
  }
  out
}

///|
fn signature_of(value : Json) -> Signature raise Refused {
  let fields = match value {
    Object(fields) => fields
    _ => raise Shape("a signature is a JSON object")
  }
  let text = match fields.get("signature") {
    Some(String(text)) => text
    _ => raise Shape("a signature carries no signature")
  }
  let header = match fields.get("header") {
    Some(Object(header)) => Some(header)
    Some(_) => raise Shape("header is a JSON object")
    None => None
  }
  {
    signed: match fields.get("protected") {
      Some(String(text)) => Some(text)
      Some(_) => raise Shape("protected is a string")
      None => None
    },
    header,
    signature: text,
  }
}

///|
fn payload_of(members : Map[String, Json]) -> (Bytes, Bool)? raise Refused {
  let text = match members.get("payload") {
    Some(String(text)) => text
    Some(_) => raise Shape("payload is a string")
    None => return None
  }
  if encoded_of(signatures_of(members)[0]) {
    Some((unwrap(text[:], "payload"), true))
  } else {
    Some((@utf8.encode(text), false))
  }
}

///|
fn document(text : StringView) -> Map[String, Json] raise Refused {
  let value = @json.loads(text) catch { _ => raise Shape("not valid JSON") }
  match value {
    Object(members) => members
    _ => raise Shape("a JWS JSON serialisation is a JSON object")
  }
}

///|
fn payload_member(message : Message) -> Json? raise Refused {
  match message.payload {
    Some(octets) =>
      if message.encoded {
        Some(Json::string(b64_of(octets[:])))
      } else {
        Some(
          Json::string(
            @utf8.decode(octets) catch {
              _ =>
                raise Shape("an unencoded payload in JSON has to be UTF-8 text")
            },
          ),
        )
      }
    None => None
  }
}
