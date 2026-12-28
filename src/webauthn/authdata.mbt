// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// W3C WebAuthn Level 3 AuthenticatorData & ClientData parsing.

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  RpIdMismatch
  OriginMismatch
  ChallengeMismatch
  TypeMismatch
  UserNotPresent
  UserNotVerified
  SignCountRollback
  Signature
}

///|
/// Parsed WebAuthn authenticator data flags (W3C WebAuthn L3 §6.1).
#derive(Eq, Debug)
pub(all) struct AuthFlags {
  user_present : Bool
  user_verified : Bool
  backup_eligible : Bool
  backup_state : Bool
  attested_data : Bool
  extension_data : Bool
}

///|
/// Parsed `AuthenticatorData` byte structure.
pub(all) struct AuthenticatorData {
  raw : Bytes
  rp_id_hash : Bytes
  flags : AuthFlags
  sign_count : UInt32
  aaguid : Bytes?
  credential_id : Bytes?
  cose_key : @cbor.Value?
}

///|
/// Parsed `clientDataJSON`.
#derive(Eq, Debug)
pub(all) struct ClientData {
  raw : Bytes
  kind : String
  challenge : String
  origin : String
  cross_origin : Bool
}

///|
/// Parse WebAuthn `AuthenticatorData` (minimum 37 bytes).
pub fn parse_auth_data(raw : BytesView) -> AuthenticatorData raise Refused {
  if raw.length() < 37 {
    raise Malformed("authenticatorData shorter than 37 bytes")
  }
  let rp_id_hash = raw[:32].to_owned()
  let fb = raw[32].to_int()
  let flags : AuthFlags = {
    user_present: (fb & 0x01) != 0,
    user_verified: (fb & 0x04) != 0,
    backup_eligible: (fb & 0x08) != 0,
    backup_state: (fb & 0x10) != 0,
    attested_data: (fb & 0x40) != 0,
    extension_data: (fb & 0x80) != 0,
  }
  let sign_count = (raw[33].to_uint() << 24) |
    (raw[34].to_uint() << 16) |
    (raw[35].to_uint() << 8) |
    raw[36].to_uint()
  let mut aaguid : Bytes? = None
  let mut credential_id : Bytes? = None
  let mut cose_key : @cbor.Value? = None
  if flags.attested_data {
    if raw.length() < 55 {
      raise Malformed("attestedCredentialData truncated")
    }
    aaguid = Some(raw[37:53].to_owned())
    let id_len = (raw[53].to_int() << 8) | raw[54].to_int()
    let id_end = 55 + id_len
    if raw.length() < id_end {
      raise Malformed("credentialId truncated")
    }
    credential_id = Some(raw[55:id_end].to_owned())
    if id_end < raw.length() {
      let decoded = @cbor.decode(raw[id_end:]) catch {
        _ => raise Malformed("invalid COSE_Key in attestedCredentialData")
      }
      cose_key = Some(decoded)
    }
  }
  {
    raw: raw.to_owned(),
    rp_id_hash,
    flags,
    sign_count,
    aaguid,
    credential_id,
    cose_key,
  }
}

///|
/// Parse WebAuthn `clientDataJSON`.
pub fn parse_client_data(raw : BytesView) -> ClientData raise Refused {
  let text = @utf8.decode(raw) catch {
    _ => raise Malformed("clientDataJSON is not UTF-8")
  }
  let val = @json.loads(text[:]) catch {
    _ => raise Malformed("clientDataJSON is not JSON")
  }
  guard val is Object(m) else {
    raise Malformed("clientDataJSON is not an object")
  }
  let kind = match m.get("type") {
    Some(String(s)) => s
    _ => raise Malformed("clientDataJSON missing type")
  }
  let challenge = match m.get("challenge") {
    Some(String(s)) => s
    _ => raise Malformed("clientDataJSON missing challenge")
  }
  let origin = match m.get("origin") {
    Some(String(s)) => s
    _ => raise Malformed("clientDataJSON missing origin")
  }
  let cross_origin = match m.get("crossOrigin") {
    Some(True) => true
    _ => false
  }
  { raw: raw.to_owned(), kind, challenge, origin, cross_origin, }
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend AuthFlags with Eq::{equal, not_equal}

///|
pub extend AuthFlags with Debug::{to_repr}

///|
pub extend ClientData with Eq::{equal, not_equal}

///|
pub extend ClientData with Debug::{to_repr}
