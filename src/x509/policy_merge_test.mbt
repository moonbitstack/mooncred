// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "x509 policy merge and aia crldp policies encode roundtrip" {
  let p = @x509.policy.merge(depth=3, bits=3072)
  assert_eq(p.depth, 3)
  assert_eq(p.bits, 3072)
  let e : @x509.Exts = {
    ..@x509.Exts::empty(),
    aia: ["http://ocsp.example.com"],
    crldp: ["http://crl.example.com/ca.crl"],
    policies: ["2.23.140.1.2.1"],
  }
  let der = e.encode()
  let back = @x509.exts(der[:])
  assert_eq(back.aia, ["http://ocsp.example.com"])
  assert_eq(back.crldp, ["http://crl.example.com/ca.crl"])
  assert_eq(back.policies, ["2.23.140.1.2.1"])
}
