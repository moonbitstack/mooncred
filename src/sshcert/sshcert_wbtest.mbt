// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "sshcert issue parse verify and cidr" {
  let ca = @ed25519.PrivateKey::new(Bytes::make(32, b'\x81')[:])
  let user = @ed25519.PrivateKey::new(Bytes::make(32, b'\x82')[:])
  let opts : Map[String, String] = Map([])
  opts["source-address"] = "10.0.0.0/8"
  let raw = issue(
    pub_key=user.public().bytes()[:],
    ca_signer=ca,
    nonce=Bytes::make(32, b'\x09')[:],
    serial=1UL,
    cert_type=User,
    key_id="leo@laptop",
    valid_principals=["leo"],
    valid_after=100UL,
    valid_before=200UL,
    critical_options=opts,
  )
  let cert = parse(raw[:])
  assert_eq(cert.key_id, "leo@laptop")
  verify(
    cert,
    ca_pub=ca.public(),
    want_type=User,
    principal="leo",
    now=150UL,
    source_ip="10.1.2.3",
  )
  let denied = try {
    verify(
      cert,
      ca_pub=ca.public(),
      want_type=User,
      principal="leo",
      now=150UL,
      source_ip="192.168.1.1",
    )
    false
  } catch {
    SourceDenied => true
    _ => false
  }
  assert_true(denied)
}
