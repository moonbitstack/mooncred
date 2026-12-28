// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9901 SD-JWT parsing and verification.

///|
/// Parse a tilde-separated SD-JWT presentation.
pub fn SdJwt::parse(compact : StringView) -> SdJwt raise Refused {
  let parts : Array[String] = []
  let buf = StringBuilder()
  for c in compact {
    if c == '~' {
      parts.push(buf.to_string())
      buf.reset()
    } else {
      buf.write_char(c)
    }
  }
  parts.push(buf.to_string())
  if parts.length() < 2 {
    raise Malformed("SD-JWT must contain at least one '~'")
  }
  let issuer_jwt = parts[0]
  let kb_raw = parts[parts.length() - 1]
  let kb_jwt : String? = if kb_raw.length() > 0 { Some(kb_raw) } else { None }
  let disclosures : Array[Disclosure] = []
  let seen : Map[String, Bool] = Map([])
  for i in 1..<(parts.length() - 1) {
    let d = Disclosure::parse(parts[i][:])
    if seen.get(d.digest) is Some(_) {
      raise DuplicateDigest(d.digest)
    }
    seen[d.digest] = true
    disclosures.push(d)
  }
  { issuer_jwt, disclosures, kb_jwt, }
}

///|
/// Verify an SD-JWT and return the reconstructed claims map.
pub fn verify_sd_jwt(
  compact : StringView,
  alg~ : @jwt.Alg,
  verifier~ : &@spec.Verifier,
  now~ : @jwt.Clock,
  kb_verifier? : &@spec.Verifier,
  kb_alg? : @jwt.Alg,
  kb_aud? : String,
  kb_nonce? : String,
) -> Map[String, Json] raise Refused {
  let sd = SdJwt::parse(compact)
  let base = @jwt.verify(sd.issuer_jwt[:], alg, verifier, now~) catch {
    @jwt.Signature => raise Signature
    _ => raise Malformed("invalid issuer JWT in SD-JWT")
  }
  let sd_set : Map[String, Bool] = Map([])
  if base.get("_sd") is Some(Array(items)) {
    for item in items {
      if item is String(dg) {
        if sd_set.get(dg) is Some(_) {
          raise DuplicateDigest(dg)
        }
        sd_set[dg] = true
      }
    }
  }
  let out : Map[String, Json] = Map([])
  for k, v in base {
    if k != "_sd" && k != "_sd_alg" {
      out[k] = v
    }
  }
  for d in sd.disclosures {
    if d.name is Some(name) {
      if sd_set.get(d.digest) is None {
        raise UnusedDisclosure(d.digest)
      }
      if name == "_sd" || name == "..." {
        raise Malformed("forbidden disclosure claim name")
      }
      out[name] = d.value
    }
  }
  if kb_verifier is Some(kv) {
    let kb_tok = match sd.kb_jwt {
      Some(t) => t
      None => raise MissingKb
    }
    let ka = kb_alg.unwrap_or(alg)
    verify_kb(kb_tok[:], sd, alg=ka, verifier=kv, aud?=kb_aud, nonce?=kb_nonce)
  }
  out
}
