// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Sign a claims set as a compact JWT.
pub fn sign(
  claims : Map[String, Json],
  alg : Alg,
  key : &@spec.Signer,
  typ~ : String? = Some("JWT"),
  extra~ : Map[String, Json] = Map([]),
  wins~ : @moonknob.Wins = Base,
  clash~ : @moonknob.OnClash[Map[String, Json]] = Panic,
) -> String {
  let head : Map[String, Json] = Map([])
  head["alg"] = Json::string(alg.name())
  match typ {
    Some(kind) => head["typ"] = Json::string(kind)
    None => ()
  }
  let merge = @moonknob.Merge::new(wins)
  let merged = merge.settle(
    clash,
    head,
    merge.union(head, extra),
    "jwt.sign: the header and `extra`",
  )
  let input = segment(merged) + "." + segment(claims)
  input + "." + wrap(key.sign(@utf8.encode(input[:])[:]))
}

///|
/// Verify a compact JWT and return its claims.
pub fn verify(
  token : StringView,
  alg : Alg,
  key : &@spec.Verifier,
  now~ : Clock,
  policy~ : Policy = policy,
  wins~ : @moonknob.Wins = Extra,
  clash~ : @moonknob.OnClash[Policy] = Ignore,
  leeway? : Int64,
  expiry? : Bool,
  issuer? : String,
  audience? : Array[String],
  replay? : &ReplayStore,
) -> Map[String, Json] raise Refused {
  let rules = settle(policy, wins, clash, leeway, expiry, issuer, audience)
  let (first, second) = split(token)
  let head = object(token[0:first], "header")
  match head.get("alg") {
    Some(String(name)) =>
      if name != alg.name() {
        raise Algorithm(want=alg.name(), got=name)
      }
    _ => raise Algorithm(want=alg.name(), got="none given")
  }
  match head.get("crit") {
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
  match rules.typ {
    Some(want) =>
      match head.get("typ") {
        Some(String(got)) =>
          if !got.equal_ignore_ascii_case(want) {
            raise Type(want~, got~)
          }
        _ => raise Type(want~, got="none given")
      }
    None => ()
  }
  let input = token[0:second]
  let given = unwrap(token[second + 1:], "signature")
  if !key.verify(@utf8.encode(input)[:], given[:]) {
    raise Signature
  }
  let claims = object(token[first + 1:second], "payload")
  match now {
    At(reading) => {
      let at = reading.to_double()
      let slack = rules.leeway.to_double()
      if rules.expiry {
        match seconds(claims, "exp") {
          Some(exp) => if at - slack >= exp { raise Expired(at=exp) }
          None => ()
        }
      }
      if rules.not_before {
        match seconds(claims, "nbf") {
          Some(nbf) => if at + slack < nbf { raise TooEarly(at=nbf) }
          None => ()
        }
      }
      if rules.issued_at {
        match seconds(claims, "iat") {
          Some(iat) => if at + slack < iat { raise IssuedAt(at=iat) }
          None => ()
        }
      }
    }
    Ignored => ()
  }
  match rules.issuer {
    Some(want) =>
      match claims.get("iss") {
        Some(String(got)) => if got != want { raise Issuer(want~, got~) }
        _ => raise Issuer(want~, got="none given")
      }
    None => ()
  }
  if rules.audience.length() > 0 && !accepts(claims, rules.audience) {
    raise Audience(want=rules.audience)
  }
  match rules.subject {
    Some(want) =>
      match claims.get("sub") {
        Some(String(got)) => if got != want { raise Subject(want~, got~) }
        _ => raise Subject(want~, got="none given")
      }
    None => ()
  }
  for claim in rules.required {
    if claims.get(claim) is None {
      raise Missing(claim~)
    }
  }
  if replay is Some(store) && claims.get("jti") is Some(String(jti)) {
    let exp = seconds(claims, "exp").map(v => v.to_int64())
    if !store.check_and_mark(jti, exp) {
      raise Replay(jti~)
    }
  }
  claims
}

///|
/// Sign a JWS-in-JWE nested JWT (RFC 7519 §5.2) via a caller-supplied encryptor.
pub fn seal_nested(
  claims : Map[String, Json],
  alg : Alg,
  key : &@spec.Signer,
  encrypt : (Bytes) -> String,
  typ~ : String? = Some("JWT"),
  extra~ : Map[String, Json] = Map([]),
) -> String {
  let inner = sign(claims, alg, key, typ~, extra~)
  encrypt(@utf8.encode(inner[:]))
}

///|
/// Decrypt and verify a JWS-in-JWE nested JWT via a caller-supplied decryptor.
pub fn open_nested(
  token : StringView,
  alg : Alg,
  key : &@spec.Verifier,
  decrypt : (StringView) -> Bytes raise Refused,
  now~ : Clock,
  policy~ : Policy = policy,
  replay? : &ReplayStore,
) -> Map[String, Json] raise Refused {
  let inner_bytes = decrypt(token)
  let inner = @utf8.decode(inner_bytes[:]) catch {
    _ => raise Shape("nested JWE payload is not UTF-8 JWT")
  }
  verify(inner[:], alg, key, now~, policy~, replay?)
}
