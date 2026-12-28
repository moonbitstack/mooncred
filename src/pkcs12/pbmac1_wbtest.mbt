// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "pkcs12 pbmac1 build and verify" {
  let salt = Bytes::make(16, b'\x11')
  let iv = Bytes::make(16, b'\x22')
  let mac_salt = Bytes::make(16, b'\x33')
  let der = build_pbmac1(
    certs=[b"cert-bytes"],
    key=None,
    passphrase="pw",
    salt=salt[:],
    iv=iv[:],
    mac_salt=mac_salt[:],
    rounds=10,
    mac_rounds=10,
  )
  let pfx = parse(der[:])
  assert_true(pfx.has_mac())
  assert_true(pfx.verify(passphrase="pw"))
  assert_false(pfx.verify(passphrase="wrong"))
  let opened = pfx.contents(passphrase="pw")
  assert_eq(opened.certs.length(), 1)
}
