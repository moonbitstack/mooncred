// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
struct MemReplay {
  seen : Map[String, Bool]
}

///|
impl @jwt.ReplayStore for MemReplay with fn check_and_mark(self, jti, _exp) {
  if self.seen.get(jti) is Some(_) {
    false
  } else {
    self.seen[jti] = true
    true
  }
}

///|
test "dpop prove verify ath and replay" {
  let seed = Bytes::make(32, b'\x42')
  let sk = @ed25519.PrivateKey::new(seed[:])
  let pk = sk.public()
  let pub_jwk = @jwk.Jwk::of_x509_key(@x509.Key::Ed25519(pk))
  let tok = prove(
    htm="POST",
    htu="https://api.example.com/resource?foo=bar#frag",
    alg=@jwt.Alg::EdDSA,
    signer=sk,
    pub_jwk~,
    iat=1000L,
    jti="jti-1",
    access_token="at-secret",
    nonce="n-1",
  )
  let store : MemReplay = { seen: Map([]), }
  let proof = verify_proof(
    tok[:],
    htm="POST",
    htu="https://api.example.com/resource",
    alg=@jwt.Alg::EdDSA,
    verifier=pk,
    now=1010L,
    expected_jkt=pub_jwk.thumbprint(),
    access_token="at-secret",
    expected_nonce="n-1",
    replay=store,
  )
  assert_eq(proof.htm, "POST")
  assert_eq(proof.htu, "https://api.example.com/resource")
  let replayed = try {
    verify_proof(
      tok[:],
      htm="POST",
      htu="https://api.example.com/resource",
      alg=@jwt.Alg::EdDSA,
      verifier=pk,
      now=1010L,
      replay=store,
    )
    |> ignore
    false
  } catch {
    Replay(jti="jti-1") => true
    _ => false
  }
  assert_true(replayed)
  let wrong_method = try {
    verify_proof(
      tok[:],
      htm="GET",
      htu="https://api.example.com/resource",
      alg=@jwt.Alg::EdDSA,
      verifier=pk,
      now=1010L,
    )
    |> ignore
    false
  } catch {
    MethodMismatch(..) => true
    _ => false
  }
  assert_true(wrong_method)
}
