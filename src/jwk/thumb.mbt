// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// JWK Thumbprint (RFC 7638) and JWK Thumbprint URI (RFC 9278).

///|
/// Canonical RFC 7638 JSON object string with required members in lexicographical order.
fn Jwk::canonical_thumbprint_json(self : Jwk) -> String {
  match self.material {
    Ec(curve~, x~, y~, ..) =>
      "{\"crv\":\"" +
      curve +
      "\",\"kty\":\"EC\",\"x\":\"" +
      wrap(x) +
      "\",\"y\":\"" +
      wrap(y) +
      "\"}"
    Okp(curve~, x~, ..) =>
      "{\"crv\":\"" + curve + "\",\"kty\":\"OKP\",\"x\":\"" + wrap(x) + "\"}"
    Rsa(modulus~, exponent~, ..) =>
      "{\"e\":\"" +
      wrap(exponent) +
      "\",\"kty\":\"RSA\",\"n\":\"" +
      wrap(modulus) +
      "\"}"
    Oct(key~) => "{\"k\":\"" + wrap(key) + "\",\"kty\":\"oct\"}"
  }
}

///|
/// Compute the RFC 7638 raw thumbprint digest bytes.
pub fn Jwk::thumbprint_bytes(self : Jwk, hash? : () -> &@spec.Hash) -> Bytes {
  let make = hash.unwrap_or(() => (@sha2.Hasher::new(kind=Sha256) : &@spec.Hash))
  let h = make()
  h.write(@utf8.encode(self.canonical_thumbprint_json()[:])[:])
  h.finish()
}

///|
/// Compute the RFC 7638 base64url-encoded JWK Thumbprint (defaults to SHA-256).
pub fn Jwk::thumbprint(self : Jwk, hash? : () -> &@spec.Hash) -> String {
  wrap(self.thumbprint_bytes(hash?))
}

///|
/// Compute the RFC 9278 JWK Thumbprint URI (`urn:ietf:params:oauth:jwk-thumbprint:sha-256:...`).
pub fn Jwk::thumbprint_uri(self : Jwk) -> String {
  "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + self.thumbprint()
}
