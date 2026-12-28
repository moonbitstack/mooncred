// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9901 SD-JWT selective presentation and Key Binding JWT (kb+jwt).

///|
/// Present a subset of disclosures (by claim name) optionally bound with a `kb+jwt`.
pub fn present(
  sd : SdJwt,
  keep~ : Array[String],
  kb_signer? : &@spec.Signer,
  kb_alg? : @jwt.Alg,
  kb_aud? : String,
  kb_nonce? : String,
  kb_iat? : Int64,
) -> SdJwt {
  let chosen : Array[Disclosure] = []
  for d in sd.disclosures {
    if d.name is Some(name) && keep.contains(name) {
      chosen.push(d)
    }
  }
  let base : SdJwt = {
    issuer_jwt: sd.issuer_jwt,
    disclosures: chosen,
    kb_jwt: None,
  }
  match kb_signer {
    Some(signer) => {
      let hash = sd_hash(base.format()[:])
      let claims : Map[String, Json] = Map([])
      claims["sd_hash"] = Json::string(hash)
      if kb_aud is Some(a) {
        claims["aud"] = Json::string(a)
      }
      if kb_nonce is Some(n) {
        claims["nonce"] = Json::string(n)
      }
      let iat = kb_iat.unwrap_or(0L)
      claims["iat"] = Json::number(iat.to_double(), repr=iat.to_string())
      let alg = kb_alg.unwrap_or(@jwt.Alg::EdDSA)
      let kb = @jwt.sign(claims, alg, signer, typ=Some("kb+jwt"))
      { ..base, kb_jwt: Some(kb), }
    }
    None => base
  }
}

///|
/// Compute the RFC 9901 `sd_hash` over `<issuer-jwt>~<d1>~...~`.
pub fn sd_hash(presentation_without_kb : StringView) -> String {
  let h = @sha2.Hasher::new(kind=Sha256)
  h.write(@utf8.encode(presentation_without_kb)[:])
  @base64.encode(h.finish()[:], kind=Url, padding=false)
}

///|
fn verify_kb(
  kb_jwt : StringView,
  sd : SdJwt,
  alg~ : @jwt.Alg,
  verifier~ : &@spec.Verifier,
  aud? : String,
  nonce? : String,
) -> Unit raise Refused {
  let head = @jwt.header(kb_jwt) catch {
    _ => raise Malformed("invalid kb+jwt header")
  }
  match head.get("typ") {
    Some(String("kb+jwt")) => ()
    _ => raise KbMismatch
  }
  let claims = @jwt.verify(kb_jwt, alg, verifier, now=Ignored) catch {
    @jwt.Signature => raise Signature
    _ => raise KbMismatch
  }
  let without_kb = ({ ..sd, kb_jwt: None, } : SdJwt).format()
  let want_hash = sd_hash(without_kb[:])
  match claims.get("sd_hash") {
    Some(String(got)) if got == want_hash => ()
    _ => raise KbMismatch
  }
  if aud is Some(want_aud) {
    match claims.get("aud") {
      Some(String(got)) if got == want_aud => ()
      _ => raise KbMismatch
    }
  }
  if nonce is Some(want_nonce) {
    match claims.get("nonce") {
      Some(String(got)) if got == want_nonce => ()
      _ => raise KbMismatch
    }
  }
}
