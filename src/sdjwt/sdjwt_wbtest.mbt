// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "sdjwt issue present verify with kb" {
  let issuer_sk = @ed25519.PrivateKey::new(Bytes::make(32, b'\x11')[:])
  let holder_sk = @ed25519.PrivateKey::new(Bytes::make(32, b'\x22')[:])
  let d_email = Disclosure::field(
    salt="salt-1",
    name="email",
    value=Json::string("leo@example.com"),
  )
  let d_role = Disclosure::field(
    salt="salt-2",
    name="role",
    value=Json::string("admin"),
  )
  let claims : Map[String, Json] = Map([])
  claims["sub"] = Json::string("user-1")
  let issued = issue_sd_jwt(
    claims,
    disclosures=[d_email, d_role],
    alg=@jwt.Alg::EdDSA,
    signer=issuer_sk,
    decoys=["decoy-a"],
  )
  let pres = present(
    issued,
    keep=["email"],
    kb_signer=holder_sk,
    kb_alg=@jwt.Alg::EdDSA,
    kb_aud="https://rp.example.com",
    kb_nonce="nonce-42",
    kb_iat=2000L,
  )
  let out = verify_sd_jwt(
    pres.format()[:],
    alg=@jwt.Alg::EdDSA,
    verifier=issuer_sk.public(),
    now=Ignored,
    kb_verifier=holder_sk.public(),
    kb_alg=@jwt.Alg::EdDSA,
    kb_aud="https://rp.example.com",
    kb_nonce="nonce-42",
  )
  assert_eq(out.get("sub"), Some(Json::string("user-1")))
  assert_eq(out.get("email"), Some(Json::string("leo@example.com")))
  assert_eq(out.get("role"), None)
  let bad_nonce = try {
    verify_sd_jwt(
      pres.format()[:],
      alg=@jwt.Alg::EdDSA,
      verifier=issuer_sk.public(),
      now=Ignored,
      kb_verifier=holder_sk.public(),
      kb_alg=@jwt.Alg::EdDSA,
      kb_aud="https://rp.example.com",
      kb_nonce="wrong",
    )
    |> ignore
    false
  } catch {
    KbMismatch => true
    _ => false
  }
  assert_true(bad_nonce)
}
