// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// OAuth 2.0 DPoP (Demonstrating Proof of Possession), RFC 9449.

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Algorithm(String)
  PrivateKeyInHeader
  MethodMismatch(want~ : String, got~ : String)
  UriMismatch(want~ : String, got~ : String)
  TokenHashMismatch
  ThumbprintMismatch
  NonceMismatch
  Expired
  Replay(jti~ : String)
  Signature
}

///|
pub(all) struct DpopProof {
  jti : String
  htm : String
  htu : String
  iat : Int64
  jkt : String
  ath : String?
  nonce : String?
  jwk : @jwk.Jwk
}

///|
/// Compute the RFC 9449 `ath` (base64url SHA-256 of the ASCII access token).
pub fn access_token_hash(access_token : StringView) -> String {
  let h = @sha2.Hasher::new(kind=Sha256)
  h.write(@utf8.encode(access_token)[:])
  @base64.encode(h.finish()[:], kind=Url, padding=false)
}

///|
/// Strip query (`?`) and fragment (`#`) from an HTTP URI per RFC 9449 §4.2.
pub fn normalize_htu(uri : StringView) -> String {
  let s = uri.to_owned()
  let q = match s.find("?") {
    Some(i) => s[:i].to_owned()
    None => s
  }
  match q.find("#") {
    Some(i) => q[:i].to_owned()
    None => q
  }
}

///|
/// Create a signed `dpop+jwt` proof string.
pub fn prove(
  htm~ : String,
  htu~ : String,
  alg~ : @jwt.Alg,
  signer~ : &@spec.Signer,
  pub_jwk~ : @jwk.Jwk,
  iat~ : Int64,
  jti~ : String,
  access_token? : String,
  nonce? : String,
) -> String raise Refused {
  if pub_jwk.is_private() {
    raise PrivateKeyInHeader
  }
  let extra : Map[String, Json] = Map([])
  extra["jwk"] = pub_jwk.json(secret=false)
  let claims : Map[String, Json] = Map([])
  claims["jti"] = Json::string(jti)
  claims["htm"] = Json::string(htm)
  claims["htu"] = Json::string(normalize_htu(htu[:]))
  claims["iat"] = Json::number(iat.to_double(), repr=iat.to_string())
  if access_token is Some(tok) {
    claims["ath"] = Json::string(access_token_hash(tok[:]))
  }
  if nonce is Some(n) {
    claims["nonce"] = Json::string(n)
  }
  @jwt.sign(claims, alg, signer, typ=Some("dpop+jwt"), extra~)
}

///|
/// Verify a `dpop+jwt` proof strictly per RFC 9449 §4.3.
pub fn verify_proof(
  proof : StringView,
  htm~ : String,
  htu~ : String,
  alg~ : @jwt.Alg,
  verifier~ : &@spec.Verifier,
  now~ : Int64,
  max_age~ : Int64 = 60L,
  expected_jkt? : String,
  access_token? : String,
  expected_nonce? : String,
  replay? : &@jwt.ReplayStore,
) -> DpopProof raise Refused {
  let head = @jwt.header(proof) catch {
    _ => raise Malformed("invalid DPoP header")
  }
  match head.get("typ") {
    Some(String("dpop+jwt")) => ()
    _ => raise Malformed("DPoP typ must be dpop+jwt")
  }
  let jwk_json = match head.get("jwk") {
    Some(v) => v
    None => raise Malformed("DPoP header missing jwk")
  }
  let parsed_jwk = @jwk.Jwk::read(jwk_json) catch {
    _ => raise Malformed("invalid jwk in DPoP header")
  }
  if parsed_jwk.is_private() {
    raise PrivateKeyInHeader
  }
  let claims = @jwt.verify(proof, alg, verifier, now=Ignored) catch {
    @jwt.Algorithm(..) => raise Algorithm(alg.name())
    @jwt.Signature => raise Signature
    _ => raise Malformed("invalid DPoP JWT")
  }
  let jti = match claims.get("jti") {
    Some(String(s)) if s.length() > 0 => s
    _ => raise Malformed("missing jti")
  }
  let got_htm = match claims.get("htm") {
    Some(String(s)) => s
    _ => raise Malformed("missing htm")
  }
  if got_htm != htm {
    raise MethodMismatch(want=htm, got=got_htm)
  }
  let got_htu = match claims.get("htu") {
    Some(String(s)) => s
    _ => raise Malformed("missing htu")
  }
  let want_htu = normalize_htu(htu[:])
  if normalize_htu(got_htu[:]) != want_htu || got_htu != want_htu {
    raise UriMismatch(want=want_htu, got=got_htu)
  }
  let iat = match claims.get("iat") {
    Some(Number(v, ..)) => v.to_int64()
    _ => raise Malformed("missing iat")
  }
  if now - iat > max_age || iat - now > max_age {
    raise Expired
  }
  let jkt = parsed_jwk.thumbprint()
  if expected_jkt is Some(want) && jkt != want {
    raise ThumbprintMismatch
  }
  let ath : String? = match claims.get("ath") {
    Some(String(s)) => Some(s)
    Some(_) => raise Malformed("ath must be a string")
    None => None
  }
  if access_token is Some(tok) {
    let want_ath = access_token_hash(tok[:])
    if ath != Some(want_ath) {
      raise TokenHashMismatch
    }
  }
  let nonce : String? = match claims.get("nonce") {
    Some(String(s)) => Some(s)
    Some(_) => raise Malformed("nonce must be a string")
    None => None
  }
  if expected_nonce is Some(want) && nonce != Some(want) {
    raise NonceMismatch
  }
  if replay is Some(store) && !store.check_and_mark(jti, Some(iat + max_age)) {
    raise Replay(jti~)
  }
  { jti, htm: got_htm, htu: got_htu, iat, jkt, ath, nonce, jwk: parsed_jwk, }
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}
