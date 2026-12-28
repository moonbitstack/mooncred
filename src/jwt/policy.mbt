// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A JOSE signature algorithm (RFC 7518 §3.1, RFC 8037, PQ ML-DSA, ES256K).
#derive(Eq, Debug)
pub(all) enum Alg {
  HS256
  HS384
  HS512
  RS256
  RS384
  RS512
  PS256
  PS384
  PS512
  ES256
  ES256K
  ES384
  ES512
  EdDSA
  MLDSA44
  MLDSA65
  MLDSA87
}

///|
pub extend Alg with Eq::{equal, not_equal}

///|
pub extend Alg with Debug::{to_repr}

///|
/// The name this algorithm goes by in a header.
pub fn Alg::name(self : Alg) -> String {
  match self {
    HS256 => "HS256"
    HS384 => "HS384"
    HS512 => "HS512"
    RS256 => "RS256"
    RS384 => "RS384"
    RS512 => "RS512"
    PS256 => "PS256"
    PS384 => "PS384"
    PS512 => "PS512"
    ES256 => "ES256"
    ES256K => "ES256K"
    ES384 => "ES384"
    ES512 => "ES512"
    EdDSA => "EdDSA"
    MLDSA44 => "ML-DSA-44"
    MLDSA65 => "ML-DSA-65"
    MLDSA87 => "ML-DSA-87"
  }
}

///|
/// Read an algorithm by name.
pub fn Alg::of(name : StringView) -> Alg raise Refused {
  match name {
    "HS256" => HS256
    "HS384" => HS384
    "HS512" => HS512
    "RS256" => RS256
    "RS384" => RS384
    "RS512" => RS512
    "PS256" => PS256
    "PS384" => PS384
    "PS512" => PS512
    "ES256" => ES256
    "ES256K" => ES256K
    "ES384" => ES384
    "ES512" => ES512
    "EdDSA" => EdDSA
    "ML-DSA-44" => MLDSA44
    "ML-DSA-65" => MLDSA65
    "ML-DSA-87" => MLDSA87
    _ => raise Algorithm(want="a registered algorithm", got=name.to_owned())
  }
}

///|
/// When the time claims are measured against.
#derive(Eq, Debug)
pub(all) enum Clock {
  At(Int64)
  Ignored
}

///|
pub extend Clock with Eq::{equal, not_equal}

///|
pub extend Clock with Debug::{to_repr}

///|
/// Open replay-protection contract for single-use `jti` consumption.
pub(open) trait ReplayStore {
  /// Returns `true` if `jti` has not been seen and is now recorded; `false` on replay.
  fn check_and_mark(Self, String, Int64?) -> Bool
}

///|
/// What a token has to satisfy beyond its signature.
#derive(Eq, Debug)
pub(all) struct Policy {
  leeway : Int64
  expiry : Bool
  not_before : Bool
  issued_at : Bool
  issuer : String?
  audience : Array[String]
  subject : String?
  typ : String?
  required : Array[String]
}

///|
pub extend Policy with Eq::{equal, not_equal}

///|
pub extend Policy with Debug::{to_repr}

///|
pub let policy : Policy = {
  leeway: 0,
  expiry: true,
  not_before: true,
  issued_at: false,
  issuer: None,
  audience: [],
  subject: None,
  typ: None,
  required: [],
}

///|
pub fn Policy::new(
  leeway~ : Int64 = policy.leeway,
  expiry~ : Bool = policy.expiry,
  not_before~ : Bool = policy.not_before,
  issued_at~ : Bool = policy.issued_at,
  issuer? : String,
  audience~ : Array[String] = policy.audience,
  subject? : String,
  typ? : String,
  required~ : Array[String] = policy.required,
) -> Policy {
  {
    leeway,
    expiry,
    not_before,
    issued_at,
    issuer,
    audience,
    subject,
    typ,
    required,
  }
}

///|
/// Why a token was not accepted.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Shape(String)
  Algorithm(want~ : String, got~ : String)
  Signature
  Expired(at~ : Double)
  TooEarly(at~ : Double)
  Issuer(want~ : String, got~ : String)
  Audience(want~ : Array[String])
  Subject(want~ : String, got~ : String)
  IssuedAt(at~ : Double)
  Type(want~ : String, got~ : String)
  Missing(claim~ : String)
  Encoding(want~ : Bool, got~ : Bool)
  Critical(name~ : String)
  Replay(jti~ : String)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
fn settle(
  base : Policy,
  wins : @moonknob.Wins,
  clash : @moonknob.OnClash[Policy],
  leeway : Int64?,
  expiry : Bool?,
  issuer : String?,
  audience : Array[String]?,
) -> Policy {
  let merge = @moonknob.Merge::new(wins)
  let merged = {
    ..base,
    leeway: merge.pick("leeway", base.leeway, leeway),
    expiry: merge.pick("expiry", base.expiry, expiry),
    issuer: merge.pick("issuer", base.issuer, issuer.map(value => Some(value))),
    audience: merge.pick("audience", base.audience, audience),
  }
  merge.settle(clash, base, merged, "jwt.verify: the policy and the arguments")
}
