// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The header of a token that has not been verified.
pub fn header(token : StringView) -> Map[String, Json] raise Refused {
  object(token[0:split(token).0], "header")
}

///|
/// The claims of a token that has not been verified.
pub fn claims_unverified(token : StringView) -> Map[String, Json] raise Refused {
  let (first, second) = split(token)
  object(token[first + 1:second], "payload")
}

///|
/// A keyed MAC, standing in as both signer and verifier.
struct Keyed {
  make : () -> &@spec.Mac
}

///|
pub fn mac(make : () -> &@spec.Mac) -> Keyed {
  { make, }
}

///|
pub extend Keyed with @spec.Signer::{sign}

///|
pub impl @spec.Signer for Keyed with fn sign(self : Keyed, msg : BytesView) -> Bytes {
  let m = (self.make)()
  m.write(msg)
  m.finish()
}

///|
pub extend Keyed with @spec.Verifier::{verify}

///|
pub impl @spec.Verifier for Keyed with fn verify(
  self : Keyed,
  msg : BytesView,
  tag : BytesView,
) -> Bool {
  let m = (self.make)()
  m.write(msg)
  @spec.eq(m.finish()[:], tag)
}

///|
fn split(token : StringView) -> (Int32, Int32) raise Refused {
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
  if count != 2 ||
    first == 0 ||
    second == first + 1 ||
    second == token.length() - 1 {
    raise Shape("a compact JWT is three dot-separated segments")
  }
  (first, second)
}

///|
fn segment(value : Map[String, Json]) -> String {
  wrap(@utf8.encode(@json.dumps(Json::object(value))[:]))
}

///|
fn wrap(raw : Bytes) -> String {
  @base64.encode(raw[:], kind=Url, padding=false)
}

///|
fn unwrap(seg : StringView, what : String) -> Bytes raise Refused {
  @base64.decode(seg, kind=Url) catch {
    _ => raise Shape("the \{what} is not base64url")
  }
}

///|
fn object(seg : StringView, what : String) -> Map[String, Json] raise Refused {
  let raw = unwrap(seg, what)
  let text = @utf8.decode(raw[:]) catch {
    _ => raise Shape("the \{what} is not UTF-8")
  }
  let value = @json.loads(text[:]) catch {
    _ => raise Shape("the \{what} is not JSON")
  }
  match value {
    Object(members) => members
    _ => raise Shape("the \{what} is not a JSON object")
  }
}

///|
fn seconds(claims : Map[String, Json], name : String) -> Double? {
  match claims.get(name) {
    Some(Number(value, ..)) => Some(value)
    _ => None
  }
}

///|
fn accepts(claims : Map[String, Json], want : Array[String]) -> Bool {
  match claims.get("aud") {
    Some(String(one)) => want.contains(one)
    Some(Array(many)) => {
      for item in many {
        if item is String(one) && want.contains(one) {
          return true
        }
      }
      false
    }
    _ => false
  }
}
