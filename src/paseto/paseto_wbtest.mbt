// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "paseto v4 local public and paserk" {
  let key = Bytes::make(32, b'\x01')
  let nonce = Bytes::make(24, b'\x02')
  let tok = v4_encrypt(
    b"hello paseto",
    key=key[:],
    nonce=nonce[:],
    footer=b"kid:1",
    implicit=b"ctx",
  )
  let pt = v4_decrypt(tok[:], key=key[:], footer=b"kid:1", implicit=b"ctx")
  assert_eq(pt, b"hello paseto")
  let bad_foot = try {
    v4_decrypt(tok[:], key=key[:], footer=b"kid:2", implicit=b"ctx") |> ignore
    false
  } catch {
    FooterMismatch => true
    _ => false
  }
  assert_true(bad_foot)
  let sk = @ed25519.PrivateKey::new(Bytes::make(32, b'\x03')[:])
  let ptok = v4_sign(b"signed payload", signer=sk, footer=b"f1")
  let msg = v4_verify(ptok[:], verifier=sk.public(), footer=b"f1")
  assert_eq(msg, b"signed payload")
  let pk = Paserk::Local(key)
  let parsed = Paserk::parse(pk.format()[:])
  assert_eq(parsed, pk)
  assert_true(pk.id().format().has_prefix("k4.lid."))
}
