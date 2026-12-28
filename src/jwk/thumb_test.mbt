// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "jwk thumbprint rfc7638 order independence and uri" {
  let a = @jwk.Jwk::parse(
    "{\"kty\":\"oct\",\"k\":\"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow\",\"kid\":\"1\"}",
  )
  let b = @jwk.Jwk::parse(
    "{\"kid\":\"other\",\"use\":\"sig\",\"k\":\"AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow\",\"kty\":\"oct\"}",
  )
  assert_eq(a.thumbprint(), b.thumbprint())
  assert_true(
    a
    .thumbprint_uri()
    .has_prefix("urn:ietf:params:oauth:jwk-thumbprint:sha-256:"),
  )
}

///|
test "jwk thumbprint okp ed25519 and x509 roundtrip" {
  let raw_pub = @base64.decode(
    "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    kind=Url,
  )
  let pub_k = @ed25519.PublicKey::new(raw_pub[:])
  let jwk = @jwk.Jwk::of_x509_key(@x509.Key::Ed25519(pub_k), id="k1")
  assert_eq(jwk.id(), Some("k1"))
  let back = jwk.to_x509_key()
  assert_true(back == @x509.Key::Ed25519(pub_k))
  assert_eq(jwk.thumbprint().length(), 43)
}
