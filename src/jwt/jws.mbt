// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// JWS messages and multi-signature signing (RFC 7515 §7.2, RFC 7797).

///|
pub(all) struct Signature {
  signed : String?
  header : Map[String, Json]?
  signature : String
}

///|
pub struct Message {
  payload : Bytes?
  signatures : Array[Signature]
  encoded : Bool
}

///|
pub fn Message::new(payload : BytesView) -> Message {
  { payload: Some(payload.to_owned()), signatures: [], encoded: true, }
}

///|
pub fn Message::payload(self : Message) -> Bytes? {
  self.payload
}

///|
pub fn Message::signatures(self : Message) -> Array[Signature] {
  self.signatures
}

///|
pub fn Message::encoded(self : Message) -> Bool {
  self.encoded
}

///|
pub fn Message::detached(self : Message) -> Message {
  { ..self, payload: None, }
}

///|
pub fn Message::sign(
  self : Message,
  alg : Alg,
  key : &@spec.Signer,
  signed~ : Map[String, Json] = Map([]),
  header~ : Map[String, Json] = Map([]),
  b64~ : Bool = true,
  bare~ : Bool = false,
) -> Message raise Refused {
  guard self.payload is Some(payload) else {
    raise Shape("a detached message has no payload to sign")
  }
  if self.signatures.length() > 0 && b64 != self.encoded {
    raise Shape("one message carries one payload, encoded one way")
  }
  if bare && !b64 {
    raise Shape("b64 has to be signed, so a bare signature is an encoded one")
  }
  if bare {
    for name, _ in signed {
      raise Shape("\{name} belongs in the header of a bare signature")
    }
  }
  for name, _ in signed {
    if name == "alg" || name == "b64" || name == "crit" {
      raise Shape("\{name} is written by the signer, not by the caller")
    }
    if header.get(name) is Some(_) {
      raise Shape("\{name} is in both headers of one signature")
    }
  }
  for name, _ in header {
    if !bare && name == "alg" {
      raise Shape("alg belongs in the header that is signed")
    }
  }
  let head : Map[String, Json] = Map([])
  if !bare {
    head["alg"] = Json::string(alg.name())
  }
  for name, value in signed {
    head[name] = value
  }
  if !b64 {
    head["b64"] = Json::boolean(false)
    head["crit"] = Json::array([Json::string("b64")])
  }
  let encoded_head = b64_of(@utf8.encode(@json.dumps(Json::object(head)))[:])
  let made = if bare {
    key.sign(signing_input("", payload, b64))
  } else {
    key.sign(signing_input(encoded_head, payload, b64))
  }
  let loose_fields : Map[String, Json] = Map([])
  if bare {
    loose_fields["alg"] = Json::string(alg.name())
  }
  let mut loose_count = 0
  for name, value in header {
    loose_count += 1
    loose_fields[name] = value
  }
  let loose : Map[String, Json]? = if loose_count > 0 || bare {
    Some(loose_fields)
  } else {
    None
  }
  let appended : Array[Signature] = []
  for one in self.signatures {
    appended.push(one)
  }
  appended.push({
    signed: if bare {
      None
    } else {
      Some(encoded_head)
    },
    header: loose,
    signature: b64_of(made[:]),
  })
  { payload: self.payload, signatures: appended, encoded: b64, }
}

///|
fn signing_input(head : String, payload : BytesView, b64 : Bool) -> Bytes {
  let out = Buffer()
  out.write_bytesview(@utf8.encode(head)[:])
  out.write_byte(0x2E)
  if b64 {
    out.write_bytesview(@utf8.encode(b64_of(payload))[:])
  } else {
    out.write_bytesview(payload)
  }
  out.to_bytes()
}

///|
fn headers_of(
  one : Signature,
) -> (Map[String, Json], Map[String, Json]) raise Refused {
  let own = protected_fields(one)
  let merged : Map[String, Json] = Map([])
  for name, value in own {
    merged[name] = value
  }
  match one.header {
    Some(extra) =>
      for name, value in extra {
        if merged.get(name) is Some(_) {
          raise Shape("\{name} is in both headers of one signature")
        }
        if name == "b64" || name == "crit" {
          raise Shape("\{name} has to be in the header that is signed")
        }
        merged[name] = value
      }
    None => ()
  }
  (own, merged)
}

///|
fn algorithm_of(merged : Map[String, Json]) -> String raise Refused {
  match merged.get("alg") {
    Some(String(name)) => name
    _ => raise Shape("the header names no algorithm")
  }
}

///|
fn encoded_of(one : Signature) -> Bool raise Refused {
  b64_of_header(protected_fields(one))
}

///|
fn protected_fields(one : Signature) -> Map[String, Json] raise Refused {
  match one.signed {
    Some(text) => object(text[:], "protected header")
    None => Map([])
  }
}

///|
fn b64_of_header(own : Map[String, Json]) -> Bool raise Refused {
  match own.get("crit") {
    Some(Array(items)) =>
      for item in items {
        match item {
          String(name) => if name != "b64" { raise Critical(name~) }
          _ => raise Shape("crit is an array of strings")
        }
      }
    Some(_) => raise Shape("crit is an array of strings")
    None => ()
  }
  match own.get("b64") {
    Some(True) => true
    Some(False) => false
    Some(_) => raise Shape("b64 is a boolean")
    None => true
  }
}

///|
fn b64_of(raw : BytesView) -> String {
  @base64.encode(raw, kind=Url, padding=false)
}
