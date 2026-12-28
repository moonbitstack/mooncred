// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// What a JWE message is allowed to ask for, including streaming decompression limits.
#derive(Eq, Debug)
pub(all) struct Policy {
  rsa1_5 : Bool
  rsa_oaep : Bool
  max_decompressed_bytes : Int32
}

///|
pub extend Policy with Eq::{equal, not_equal}

///|
pub extend Policy with Debug::{to_repr}

///|
/// Default policy: accepts all RFC 7518 algorithms and caps `zip: DEF` at 1 MiB.
pub let policy : Policy = {
  rsa1_5: true,
  rsa_oaep: true,
  max_decompressed_bytes: 1_048_576,
}

///|
/// Strict policy: disables `RSA1_5` and `RSA-OAEP` (SHA-1), caps `zip: DEF` at 1 MiB.
pub let strict : Policy = {
  rsa1_5: false,
  rsa_oaep: false,
  max_decompressed_bytes: 1_048_576,
}

///|
pub fn Policy::new(
  rsa1_5~ : Bool = policy.rsa1_5,
  rsa_oaep~ : Bool = policy.rsa_oaep,
  max_decompressed_bytes~ : Int32 = policy.max_decompressed_bytes,
) -> Policy {
  { rsa1_5, rsa_oaep, max_decompressed_bytes, }
}

///|
/// Three-layer policy merge powered by `@moonknob.Merge`.
pub fn Policy::merge(
  base : Policy,
  rsa1_5? : Bool,
  rsa_oaep? : Bool,
  max_decompressed_bytes? : Int32,
  wins~ : @moonknob.Wins = @moonknob.Extra,
  clash~ : @moonknob.OnClash[Policy] = @moonknob.Ignore,
) -> Policy {
  let m = @moonknob.Merge::new(wins)
  let merged : Policy = {
    rsa1_5: m.pick("rsa1_5", base.rsa1_5, rsa1_5),
    rsa_oaep: m.pick("rsa_oaep", base.rsa_oaep, rsa_oaep),
    max_decompressed_bytes: m.pick(
      "max_decompressed_bytes",
      base.max_decompressed_bytes,
      max_decompressed_bytes,
    ),
  }
  m.settle(clash, base, merged, "jwe.Policy")
}

///|
fn Policy::allows(self : Policy, alg : Alg) -> Bool {
  match alg {
    Rsa1_5 => self.rsa1_5
    RsaOaep => self.rsa_oaep
    _ => true
  }
}
