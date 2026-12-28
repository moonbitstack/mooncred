// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn merge(
  protected_header : Map[String, Json],
  shared : Map[String, Json],
  own : Map[String, Json],
) -> Map[String, Json] raise Refused {
  let out : Map[String, Json] = Map([])
  for name, value in protected_header {
    out[name] = value
  }
  for table in [shared, own] {
    for name, value in table {
      if out.get(name) is Some(_) {
        raise Malformed("\{name} is named in two headers of one message")
      }
      out[name] = value
    }
  }
  out
}

///|
fn place(
  into : Map[String, Json],
  placed : Map[String, Json],
  name : String,
  value : Json,
) -> Unit {
  if placed.get(name) is None && into.get(name) is None {
    into[name] = value
  }
}

///|
fn place_kid(
  into : Map[String, Json],
  placed : Map[String, Json],
  from : Map[String, Json],
) -> Unit {
  match from.get("kid") {
    Some(kid) => place(into, placed, "kid", kid)
    None => ()
  }
}

///|
fn count_of(map : Map[String, Json]) -> Int32 {
  let mut n = 0
  for _, _ in map {
    n += 1
  }
  n
}

///|
fn object_or_empty(
  raw : Bytes,
  what : String,
) -> Map[String, Json] raise Refused {
  if raw.length() == 0 {
    return Map([])
  }
  object_of(raw, what)
}

///|
fn field_bytes(
  members : Map[String, Json],
  name : String,
) -> Bytes raise Refused {
  match members.get(name) {
    Some(String(text)) => b64_decode(text)
    Some(_) => raise Malformed(name + " is a string")
    None => raise Malformed("the message has no " + name)
  }
}
