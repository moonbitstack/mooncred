// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Attribute value carried by principals and authorization contexts.
#derive(Eq, @debug.Debug)
pub(all) enum Value {
  Bool(Bool)
  Int(Int64)
  Str(String)
  List(Array[Value])
}

///|
/// Converts a JSON value to an authorization attribute when representable.
pub fn Value::of_json(json : @json.Json) -> Value? {
  match json {
    True => Some(Bool(true))
    False => Some(Bool(false))
    Number(n, ..) => Some(Int(n.to_int64()))
    String(s) => Some(Str(s))
    Array(items) => {
      let out : Array[Value] = []
      for item in items {
        match Value::of_json(item) {
          Some(v) => out.push(v)
          None => ()
        }
      }
      Some(List(out))
    }
    _ => None
  }
}

///|
/// Authenticated identity passed to an authorizer.
#derive(Eq, @debug.Debug)
pub(all) struct Principal {
  subject : String
  roles : Array[String]
  scopes : Array[String]
  attrs : Map[String, Value]
}

///|
/// Builds a principal from explicit fields.
pub fn Principal::new(
  subject~ : String,
  roles~ : Array[String] = [],
  scopes~ : Array[String] = [],
  attrs~ : Map[String, Value] = Map([]),
) -> Principal {
  { subject, roles, scopes, attrs, }
}

///|
/// Projects verified JWT claims into a principal.
pub fn Principal::of_claims(claims : Map[String, @json.Json]) -> Principal {
  let subject = match claims.get("sub") {
    Some(String(s)) => s
    _ => ""
  }
  let roles : Array[String] = []
  match claims.get("roles") {
    Some(Array(items)) =>
      for item in items {
        match item {
          String(r) => roles.push(r)
          _ => ()
        }
      }
    _ => ()
  }
  let scopes : Array[String] = []
  match claims.get("scope") {
    Some(String(s)) =>
      for part in s.split(" ") {
        let word = part.to_owned()
        if word != "" {
          scopes.push(word)
        }
      }
    _ => ()
  }
  match claims.get("scopes") {
    Some(Array(items)) =>
      for item in items {
        match item {
          String(sc) => if !scopes.contains(sc) { scopes.push(sc) }
          _ => ()
        }
      }
    _ => ()
  }
  let attrs : Map[String, Value] = Map([])
  for k, v in claims {
    match Value::of_json(v) {
      Some(av) => attrs[k] = av
      None => ()
    }
  }
  { subject, roles, scopes, attrs, }
}

///|
/// Projects a verified X.509 certificate into a principal.
pub fn Principal::of_cert(cert : @x509.Cert) -> Principal {
  let subject = cert.subject.cn().unwrap_or("")
  let attrs : Map[String, Value] = Map([])
  let sans : Array[Value] = []
  for name in cert.exts.san {
    match name {
      Dns(s) => sans.push(Str(s))
      Email(s) => sans.push(Str(s))
      Uri(s) => sans.push(Str(s))
      _ => ()
    }
  }
  if !sans.is_empty() {
    attrs["san"] = List(sans)
  }
  { subject, roles: [], scopes: [], attrs, }
}

///|
/// Authorization query evaluated by an `Authorizer`.
#derive(Eq, @debug.Debug)
pub(all) struct Request {
  principal : Principal
  action : String
  resource : String
  context : Map[String, Value]
}

///|
/// Builds an authorization request.
pub fn Request::new(
  principal~ : Principal,
  action~ : String,
  resource~ : String,
  context~ : Map[String, Value] = Map([]),
) -> Request {
  { principal, action, resource, context, }
}

///|
/// Result of evaluating an authorization request.
#derive(Eq, @debug.Debug)
pub(all) enum Decision {
  Allow
  Deny(reason~ : String)
}

///|
/// Returns true when the decision allows access.
pub fn Decision::is_allowed(self : Decision) -> Bool {
  match self {
    Allow => true
    Deny(..) => false
  }
}

///|
/// Policy construction or lookup failure.
#derive(Eq, @debug.Debug)
pub(all) suberror Refused {
  Cycle(role~ : String)
  Unknown(kind~ : String)
  Malformed(at~ : String, reason~ : String)
}

///|
/// Open authorization policy contract implemented by built-in and custom engines.
pub(open) trait Authorizer {
  fn decide(Self, Request) -> Decision raise Refused
}
