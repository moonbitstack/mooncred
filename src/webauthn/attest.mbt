// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// W3C WebAuthn L3 attestation object & policies with @moonknob.Merge.

///|
pub(all) struct Attestation {
  fmt : String
  auth_data : AuthenticatorData
  att_stmt : @cbor.Value
}

///|
/// Parse a CBOR-encoded WebAuthn `attestationObject`.
pub fn parse_attestation(raw : BytesView) -> Attestation raise Refused {
  let val = @cbor.decode(raw) catch {
    _ => raise Malformed("invalid attestationObject CBOR")
  }
  let fmt = match val.get(Text("fmt")) {
    Some(Text(s)) => s
    _ => raise Malformed("attestationObject missing fmt")
  }
  let auth_bytes = match val.get(Text("authData")) {
    Some(Bytes(b)) => b
    _ => raise Malformed("attestationObject missing authData")
  }
  let att_stmt = val.get(Text("attStmt")).unwrap_or(Map([]))
  { fmt, auth_data: parse_auth_data(auth_bytes[:]), att_stmt, }
}

///|
#derive(Eq, Debug)
pub(all) struct RegistrationPolicy {
  rp_id : String
  origin : String
  require_uv : Bool
}

///|
pub fn RegistrationPolicy::merge(
  base : RegistrationPolicy,
  rp_id? : String,
  origin? : String,
  require_uv? : Bool,
  wins~ : @moonknob.Wins = @moonknob.Extra,
  clash~ : @moonknob.OnClash[RegistrationPolicy] = @moonknob.Ignore,
) -> RegistrationPolicy {
  let m = @moonknob.Merge::new(wins)
  let merged : RegistrationPolicy = {
    rp_id: m.pick("rp_id", base.rp_id, rp_id),
    origin: m.pick("origin", base.origin, origin),
    require_uv: m.pick("require_uv", base.require_uv, require_uv),
  }
  m.settle(clash, base, merged, "webauthn.RegistrationPolicy")
}

///|
#derive(Eq, Debug)
pub(all) struct AssertionPolicy {
  rp_id : String
  origin : String
  require_uv : Bool
  prev_sign_count : UInt32
}

///|
pub fn AssertionPolicy::merge(
  base : AssertionPolicy,
  rp_id? : String,
  origin? : String,
  require_uv? : Bool,
  prev_sign_count? : UInt32,
  wins~ : @moonknob.Wins = @moonknob.Extra,
  clash~ : @moonknob.OnClash[AssertionPolicy] = @moonknob.Ignore,
) -> AssertionPolicy {
  let m = @moonknob.Merge::new(wins)
  let merged : AssertionPolicy = {
    rp_id: m.pick("rp_id", base.rp_id, rp_id),
    origin: m.pick("origin", base.origin, origin),
    require_uv: m.pick("require_uv", base.require_uv, require_uv),
    prev_sign_count: m.pick(
      "prev_sign_count",
      base.prev_sign_count,
      prev_sign_count,
    ),
  }
  m.settle(clash, base, merged, "webauthn.AssertionPolicy")
}

///|
pub extend RegistrationPolicy with Eq::{equal, not_equal}

///|
pub extend RegistrationPolicy with Debug::{to_repr}

///|
pub extend AssertionPolicy with Eq::{equal, not_equal}

///|
pub extend AssertionPolicy with Debug::{to_repr}
