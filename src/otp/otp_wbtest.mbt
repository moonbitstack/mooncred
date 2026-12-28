// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "otpauth uri roundtrip and recovery codes" {
  let u : OtpUri = {
    kind: Totp,
    label: "alice@example.com",
    secret: b"12345678901234567890",
    issuer: Some("MoonStack"),
    digits: 6,
    period: 30UL,
    counter: 0UL,
  }
  let text = u.to_uri()
  let back = OtpUri::parse(text[:])
  assert_eq(back, u)
  let rs = RecoverySet::new(["AAAA-1111", "BBBB-2222"], salt=b"salt")
  assert_true(rs.consume("AAAA-1111"))
  assert_false(rs.consume("AAAA-1111"))
  assert_true(rs.consume("BBBB-2222"))
}
