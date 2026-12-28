// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "ct sct verify and distinct operator policy" {
  let sk1 = @ed25519.PrivateKey::new(Bytes::make(32, b'\x71')[:])
  let id1 = log_id_of(sk1.public().bytes()[:])
  let cert = b"dummy-cert-der"
  let base_sct : Sct = {
    version: 0,
    log_id: id1,
    timestamp: 123456UL,
    extensions: b"",
    hash_alg: 4,
    sig_alg: 3,
    signature: b"",
  }
  let input = sct_signed_input(base_sct, cert[:])
  let sig = sk1.sign(input[:])
  let sct : Sct = { ..base_sct, signature: sig, }
  let logs : Array[CtLog] = [
    { id: id1, operator: "LogOpA", verifier: sk1.public(), },
  ]
  let op = verify_sct(sct, cert[:], logs~)
  assert_eq(op, "LogOpA")
  let rejected = try {
    verify_sct_policy([sct, sct], cert[:], logs~, policy={ min_operators: 2, })
    |> ignore
    false
  } catch {
    InsufficientLogs(want=2, got=1) => true
    _ => false
  }
  assert_true(rejected)
}
