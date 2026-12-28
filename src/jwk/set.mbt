// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A JWK Set (RFC 7517 §5).
struct Set {
  keys : Array[Jwk]
}

///|
pub fn Set::read(value : Json, skip~ : Bool = true) -> Set raise Refused {
  let members = match value {
    Object(members) => members
    _ => raise Shape("a JWK set is a JSON object")
  }
  let listed = match members.get("keys") {
    Some(Array(items)) => items
    _ => raise Shape("a JWK set has a `keys` array")
  }
  let keys : Array[Jwk] = []
  for item in listed {
    if skip {
      keys.push(Jwk::read(item)) catch {
        _ => ()
      }
    } else {
      keys.push(Jwk::read(item))
    }
  }
  { keys, }
}

///|
pub fn Set::parse(text : StringView, skip~ : Bool = true) -> Set raise Refused {
  Set::read(document(text), skip~)
}

///|
pub fn Set::keys(self : Set) -> Array[Jwk] {
  self.keys
}

///|
pub fn Set::by_id(self : Set, id : StringView) -> Jwk? {
  for key in self.keys {
    if key.id is Some(name) && name[:] == id {
      return Some(key)
    }
  }
  None
}

///|
pub fn Set::pick(
  self : Set,
  alg~ : String,
  id? : String,
  usage~ : String? = Some("sig"),
  first~ : Bool = false,
) -> Jwk? {
  match id {
    Some(name) =>
      match self.by_id(name[:]) {
        Some(key) => if suits(key, alg, usage) { Some(key) } else { None }
        None => None
      }
    None => {
      let mut found : Jwk? = None
      for key in self.keys {
        if suits(key, alg, usage) {
          if found is Some(_) && !first {
            return None
          }
          if found is None {
            found = Some(key)
          }
        }
      }
      found
    }
  }
}

///|
fn suits(key : Jwk, alg : String, want : String?) -> Bool {
  if want is Some(kind) && key.usage is Some(usage) && usage != kind {
    return false
  }
  if key.ops.length() > 0 &&
    !key.ops.contains("verify") &&
    !key.ops.contains("sign") {
    return false
  }
  match key.alg {
    Some(named) => named == alg
    None => true
  }
}
