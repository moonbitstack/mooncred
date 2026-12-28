// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9901 SD-JWT disclosure encoding and issuance.

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  DuplicateDigest(String)
  UnusedDisclosure(String)
  MissingKb
  KbMismatch
  Signature
}

///|
/// A single RFC 9901 selective disclosure: `[salt, claim_name?, value]`.
#derive(Eq, Debug)
pub(all) struct Disclosure {
  salt : String
  name : String?
  value : Json
  encoded : String
  digest : String
}

///|
/// An issued or presented SD-JWT bundle.
pub(all) struct SdJwt {
  issuer_jwt : String
  disclosures : Array[Disclosure]
  kb_jwt : String?
}

///|
/// Base64url SHA-256 digest of an encoded disclosure string.
pub fn disclosure_digest(encoded : StringView) -> String {
  let h = @sha2.Hasher::new(kind=Sha256)
  h.write(@utf8.encode(encoded)[:])
  @base64.encode(h.finish()[:], kind=Url, padding=false)
}

///|
/// Create an object property disclosure `[salt, name, value]`.
pub fn Disclosure::field(
  salt~ : String,
  name~ : String,
  value~ : Json,
) -> Disclosure {
  let arr = Json::array([Json::string(salt), Json::string(name), value])
  let encoded = @base64.encode(
    @utf8.encode(@json.dumps(arr)[:])[:],
    kind=Url,
    padding=false,
  )
  let digest = disclosure_digest(encoded[:])
  { salt, name: Some(name), value, encoded, digest, }
}

///|
/// Create an array element disclosure `[salt, value]`.
pub fn Disclosure::element(salt~ : String, value~ : Json) -> Disclosure {
  let arr = Json::array([Json::string(salt), value])
  let encoded = @base64.encode(
    @utf8.encode(@json.dumps(arr)[:])[:],
    kind=Url,
    padding=false,
  )
  let digest = disclosure_digest(encoded[:])
  { salt, name: None, value, encoded, digest, }
}

///|
/// Decode a base64url disclosure string.
pub fn Disclosure::parse(encoded : StringView) -> Disclosure raise Refused {
  let raw = @base64.decode(encoded, kind=Url) catch {
    _ => raise Malformed("disclosure is not base64url")
  }
  let text = @utf8.decode(raw[:]) catch {
    _ => raise Malformed("disclosure is not UTF-8")
  }
  let val = @json.loads(text[:]) catch {
    _ => raise Malformed("disclosure is not JSON")
  }
  let digest = disclosure_digest(encoded)
  match val {
    Array([String(salt), String(name), value]) =>
      { salt, name: Some(name), value, encoded: encoded.to_owned(), digest, }
    Array([String(salt), value]) =>
      { salt, name: None, value, encoded: encoded.to_owned(), digest, }
    _ => raise Malformed("disclosure must be 2 or 3 element array")
  }
}

///|
/// Issue an SD-JWT with optional selective disclosures and decoy digests.
pub fn issue_sd_jwt(
  claims : Map[String, Json],
  disclosures~ : Array[Disclosure],
  alg~ : @jwt.Alg,
  signer~ : &@spec.Signer,
  decoys~ : Array[String] = [],
) -> SdJwt {
  let payload : Map[String, Json] = Map([])
  for k, v in claims {
    payload[k] = v
  }
  let sd : Array[Json] = []
  for d in disclosures {
    if d.name is Some(_) {
      sd.push(Json::string(d.digest))
    }
  }
  for decoy in decoys {
    sd.push(Json::string(disclosure_digest(decoy[:])))
  }
  if sd.length() > 0 {
    payload["_sd"] = Json::array(sd)
    payload["_sd_alg"] = Json::string("sha-256")
  }
  let issuer_jwt = @jwt.sign(payload, alg, signer, typ=Some("sd-jwt"))
  { issuer_jwt, disclosures, kb_jwt: None, }
}

///|
/// Serialize an SD-JWT in compact tilde-separated format.
pub fn SdJwt::format(self : SdJwt) -> String {
  let out = StringBuilder()
  out.write_string(self.issuer_jwt)
  for d in self.disclosures {
    out.write_char('~')
    out.write_string(d.encoded)
  }
  out.write_char('~')
  if self.kb_jwt is Some(kb) {
    out.write_string(kb)
  }
  out.to_string()
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Disclosure with Eq::{equal, not_equal}

///|
pub extend Disclosure with Debug::{to_repr}
