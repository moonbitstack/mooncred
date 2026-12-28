// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "jwe hpke roundtrip and policy merge" {
  let r_priv = Bytes::make(32, b'\x19')
  let e_priv = Bytes::make(32, b'\x2a')
  let r_pub = @x509.PrivateKey::X25519(r_priv).public()
  guard r_pub is X25519(r_pub_bytes) else { fail("expected X25519") }
  let tok = seal_hpke(
    b"hpke secret",
    recipient_pub=r_pub_bytes[:],
    ephemeral_priv=e_priv[:],
    info=b"ctx",
  )
  let pt = open_hpke(tok[:], recipient_priv=r_priv[:], info=b"ctx")
  assert_eq(pt, b"hpke secret")
  let merged = policy.merge(rsa1_5=false, max_decompressed_bytes=1024)
  assert_false(merged.rsa1_5)
  assert_true(merged.rsa_oaep)
  assert_eq(merged.max_decompressed_bytes, 1024)
}

///|
test "jwe def streaming limit rejects oversized inflation" {
  let big = Bytes::make(4096, b'A')
  let deflated = squeeze(big[:])
  let fields : Map[String, Json] = Map([])
  fields["zip"] = Json::string("DEF")
  let ok = loosen(deflated, fields, limit=8192)
  assert_eq(ok.length(), 4096)
  let rejected = try {
    loosen(deflated, fields, limit=128) |> ignore
    false
  } catch {
    Malformed(_) => true
    _ => false
  }
  assert_true(rejected)
}
