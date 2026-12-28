// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "cose multi sign and key thumbprint" {
  let sk = @ed25519.PrivateKey::new(Bytes::make(32, b'\x31')[:])
  let msg = sign_multi(b"multi", [(EdDSA, sk, Some(b"k1"))])
  let out = verify_multi(msg[:], sk.public(), alg=EdDSA)
  assert_eq(out, b"multi")
  let ck : CoseKey = Okp(crv=6L, x=sk.public().bytes())
  assert_eq(ck.thumbprint().length(), 43)
}
