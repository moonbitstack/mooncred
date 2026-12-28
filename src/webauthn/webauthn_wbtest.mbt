// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "webauthn authdata flags and assertion verification" {
  let sk = @ed25519.PrivateKey::new(Bytes::make(32, b'\x55')[:])
  let rp_id = "example.com"
  let rp_hash = sha256(@utf8.encode(rp_id)[:])
  let ad_buf = Buffer()
  ad_buf.write_bytesview(rp_hash[:])
  // UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10)
  ad_buf.write_byte(b'\x1d')
  // signCount = 7
  ad_buf.write_bytesview(b"\x00\x00\x00\x07")
  let ad_raw = ad_buf.to_bytes()
  let cd_raw = @utf8.encode(
    "{\"type\":\"webauthn.get\",\"challenge\":\"ch-1\",\"origin\":\"https://example.com\"}",
  )
  let signed = Buffer()
  signed.write_bytesview(ad_raw[:])
  signed.write_bytesview(sha256(cd_raw[:])[:])
  let sig = sk.sign(signed.to_bytes()[:])
  let policy : AssertionPolicy = {
    rp_id,
    origin: "https://example.com",
    require_uv: true,
    prev_sign_count: 5U,
  }
  let ad = verify_assertion(
    ad_raw[:],
    cd_raw[:],
    sig[:],
    challenge="ch-1",
    verifier=sk.public(),
    policy~,
  )
  assert_true(ad.flags.user_present)
  assert_true(ad.flags.user_verified)
  assert_true(ad.flags.backup_eligible)
  assert_true(ad.flags.backup_state)
  assert_eq(ad.sign_count, 7U)
  let rollback = try {
    verify_assertion(
      ad_raw[:],
      cd_raw[:],
      sig[:],
      challenge="ch-1",
      verifier=sk.public(),
      policy=policy.merge(prev_sign_count=7U),
    )
    |> ignore
    false
  } catch {
    SignCountRollback => true
    _ => false
  }
  assert_true(rollback)
}
