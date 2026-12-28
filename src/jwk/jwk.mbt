// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
#derive(Eq, Debug)
pub(all) enum Material {
  Oct(key~ : Bytes)
  Rsa(modulus~ : Bytes, exponent~ : Bytes, secret~ : Bytes?)
  Ec(curve~ : String, x~ : Bytes, y~ : Bytes, secret~ : Bytes?)
  Okp(curve~ : String, x~ : Bytes, secret~ : Bytes?)
}

///|
pub extend Material with Eq::{equal, not_equal}

///|
pub extend Material with Debug::{to_repr}

///|
#derive(Eq, Debug)
pub(all) struct Crt {
  p : Bytes
  q : Bytes
  dp : Bytes
  dq : Bytes
  qi : Bytes
}

///|
pub extend Crt with Eq::{equal, not_equal}

///|
pub extend Crt with Debug::{to_repr}

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Shape(String)
  Missing(field~ : String)
  NotBase64(field~ : String)
  Unknown(kty~ : String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
struct Jwk {
  material : Material
  id : String?
  alg : String?
  usage : String?
  ops : Array[String]
  crt : Crt?
}

///|
pub fn Jwk::read(value : Json) -> Jwk raise Refused {
  let members = match value {
    Object(members) => members
    _ => raise Shape("a JWK is a JSON object")
  }
  let kty = text(members, "kty")
  let mut crt : Crt? = None
  let material = match kty {
    "oct" => Material::Oct(key=raw(members, "k"))
    "RSA" => {
      let secret = optional(members, "d")
      crt = primes(members)
      Material::Rsa(
        modulus=raw(members, "n"),
        exponent=raw(members, "e"),
        secret~,
      )
    }
    "EC" =>
      Material::Ec(
        curve=text(members, "crv"),
        x=raw(members, "x"),
        y=raw(members, "y"),
        secret=optional(members, "d"),
      )
    "OKP" =>
      Material::Okp(
        curve=text(members, "crv"),
        x=raw(members, "x"),
        secret=optional(members, "d"),
      )
    other => raise Unknown(kty=other)
  }
  let ops : Array[String] = []
  if members.get("key_ops") is Some(Array(items)) {
    for item in items {
      if item is String(name) {
        ops.push(name)
      }
    }
  }
  {
    material,
    id: maybe(members, "kid"),
    alg: maybe(members, "alg"),
    usage: maybe(members, "use"),
    ops,
    crt,
  }
}

///|
pub fn Jwk::parse(text : StringView) -> Jwk raise Refused {
  Jwk::read(document(text))
}

///|
pub fn Jwk::material(self : Jwk) -> Material {
  self.material
}

///|
pub fn Jwk::id(self : Jwk) -> String? {
  self.id
}

///|
pub fn Jwk::alg(self : Jwk) -> String? {
  self.alg
}

///|
pub fn Jwk::usage(self : Jwk) -> String? {
  self.usage
}

///|
pub fn Jwk::ops(self : Jwk) -> Array[String] {
  self.ops
}

///|
pub fn Jwk::crt(self : Jwk) -> Crt? {
  self.crt
}

///|
pub fn Jwk::is_private(self : Jwk) -> Bool {
  match self.material {
    Oct(..) => true
    Rsa(secret~, ..) => secret is Some(_)
    Ec(secret~, ..) => secret is Some(_)
    Okp(secret~, ..) => secret is Some(_)
  }
}

///|
pub fn Jwk::json(self : Jwk, secret~ : Bool = false) -> Json {
  let out : Map[String, Json] = Map([])
  match self.material {
    Oct(key~) => {
      out["kty"] = Json::string("oct")
      out["k"] = Json::string(wrap(key))
    }
    Rsa(modulus~, exponent~, secret=hidden) => {
      out["kty"] = Json::string("RSA")
      out["n"] = Json::string(wrap(modulus))
      out["e"] = Json::string(wrap(exponent))
      if secret {
        match hidden {
          Some(d) => {
            out["d"] = Json::string(wrap(d))
            match self.crt {
              Some(parts) => {
                out["p"] = Json::string(wrap(parts.p))
                out["q"] = Json::string(wrap(parts.q))
                out["dp"] = Json::string(wrap(parts.dp))
                out["dq"] = Json::string(wrap(parts.dq))
                out["qi"] = Json::string(wrap(parts.qi))
              }
              None => ()
            }
          }
          None => ()
        }
      }
    }
    Ec(curve~, x~, y~, secret=hidden) => {
      out["kty"] = Json::string("EC")
      out["crv"] = Json::string(curve)
      out["x"] = Json::string(wrap(x))
      out["y"] = Json::string(wrap(y))
      if secret {
        match hidden {
          Some(d) => out["d"] = Json::string(wrap(d))
          None => ()
        }
      }
    }
    Okp(curve~, x~, secret=hidden) => {
      out["kty"] = Json::string("OKP")
      out["crv"] = Json::string(curve)
      out["x"] = Json::string(wrap(x))
      if secret {
        match hidden {
          Some(d) => out["d"] = Json::string(wrap(d))
          None => ()
        }
      }
    }
  }
  match self.usage {
    Some(v) => out["use"] = Json::string(v)
    None => ()
  }
  if self.ops.length() > 0 {
    out["key_ops"] = Json::array(self.ops.map(Json::string))
  }
  match self.alg {
    Some(v) => out["alg"] = Json::string(v)
    None => ()
  }
  match self.id {
    Some(v) => out["kid"] = Json::string(v)
    None => ()
  }
  Json::object(out)
}

///|
/// Convert a public JWK to an `@x509.Key`.
pub fn Jwk::to_x509_key(self : Jwk) -> @x509.Key raise Refused {
  match self.material {
    Rsa(modulus~, exponent~, ..) => {
      let k = @rsa.PublicKey::new(modulus[:], exponent[:]) catch {
        _ => raise Shape("invalid RSA public key parameters")
      }
      @x509.Key::Rsa(k)
    }
    Ec(curve~, x~, y~, ..) => {
      let c : @curve.Curve = match curve {
        "P-256" => P256
        "P-384" => P384
        "P-521" => P521
        "secp256k1" => Secp256k1
        other => raise Unknown(kty=other)
      }
      let buf = Buffer()
      buf.write_byte(b'\x04')
      buf.write_bytesview(x[:])
      buf.write_bytesview(y[:])
      let k = @ecdsa.PublicKey::new(buf.to_bytes()[:], curve=c) catch {
        _ => raise Shape("invalid EC public key point")
      }
      @x509.Key::Ec(k)
    }
    Okp(curve="Ed25519", x~, ..) => {
      let k = @ed25519.PublicKey::new(x[:]) catch {
        _ => raise Shape("invalid Ed25519 public key")
      }
      @x509.Key::Ed25519(k)
    }
    Okp(curve="Ed448", x~, ..) => {
      let k = @ed448.PublicKey::new(x[:]) catch {
        _ => raise Shape("invalid Ed448 public key")
      }
      @x509.Key::Ed448(k)
    }
    Okp(curve="X25519", x~, ..) => @x509.Key::X25519(x)
    _ => raise Unknown(kty="unsupported JWK for X.509 conversion")
  }
}

///|
/// Convert an `@x509.Key` to a public `Jwk`.
pub fn Jwk::of_x509_key(key : @x509.Key, id? : String) -> Jwk raise Refused {
  let material : Material = match key {
    Rsa(k) =>
      Material::Rsa(modulus=k.modulus(), exponent=k.exponent(), secret=None)
    Ec(k) => {
      let raw = k.bytes()
      let size = k.curve().size()
      let crv = match k.curve() {
        P256 => "P-256"
        P384 => "P-384"
        P521 => "P-521"
        Secp256k1 => "secp256k1"
        _ => raise Unknown(kty="unsupported curve for JWK")
      }
      Material::Ec(
        curve=crv,
        x=raw[1:1 + size].to_owned(),
        y=raw[1 + size:1 + 2 * size].to_owned(),
        secret=None,
      )
    }
    Ed25519(k) => Material::Okp(curve="Ed25519", x=k.bytes(), secret=None)
    Ed448(k) => Material::Okp(curve="Ed448", x=k.bytes(), secret=None)
    X25519(k) => Material::Okp(curve="X25519", x=k, secret=None)
    _ => raise Unknown(kty="unsupported X.509 key type for JWK")
  }
  { material, id, alg: None, usage: None, ops: [], crt: None, }
}

///|
fn document(text : StringView) -> Json raise Refused {
  @json.loads(text) catch {
    _ => raise Shape("not valid JSON")
  }
}

///|
fn text(members : Map[String, Json], field : String) -> String raise Refused {
  match members.get(field) {
    Some(String(value)) => value
    _ => raise Missing(field~)
  }
}

///|
fn raw(members : Map[String, Json], field : String) -> Bytes raise Refused {
  let encoded = text(members, field)
  @base64.decode(encoded[:], kind=Url) catch {
    _ => raise NotBase64(field~)
  }
}

///|
fn optional(
  members : Map[String, Json],
  field : String,
) -> Bytes? raise Refused {
  if members.get(field) is Some(String(_)) {
    Some(raw(members, field))
  } else {
    None
  }
}

///|
fn primes(members : Map[String, Json]) -> Crt? raise Refused {
  let names = ["p", "q", "dp", "dq", "qi"]
  let mut seen = 0
  for name in names {
    if members.get(name) is Some(_) {
      seen += 1
    }
  }
  if seen == 0 {
    return None
  }
  if seen != names.length() {
    for name in names {
      if members.get(name) is None {
        raise Missing(field=name)
      }
    }
  }
  Some({
    p: raw(members, "p"),
    q: raw(members, "q"),
    dp: raw(members, "dp"),
    dq: raw(members, "dq"),
    qi: raw(members, "qi"),
  })
}

///|
fn maybe(members : Map[String, Json], field : String) -> String? {
  match members.get(field) {
    Some(String(value)) => Some(value)
    _ => None
  }
}

///|
fn wrap(value : Bytes) -> String {
  @base64.encode(value[:], kind=Url, padding=false)
}
