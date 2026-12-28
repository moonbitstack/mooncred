// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// W3C WebAuthn L3 registration & assertion verification.

///|
fn sha256(data : BytesView) -> Bytes {
  let h = @sha2.Hasher::new(kind=Sha256)
  h.write(data)
  h.finish()
}

///|
/// Verify a WebAuthn registration ceremony (`webauthn.create`).
pub fn verify_registration(
  attestation_raw : BytesView,
  client_data_raw : BytesView,
  challenge~ : StringView,
  policy~ : RegistrationPolicy,
) -> AuthenticatorData raise Refused {
  let cd = parse_client_data(client_data_raw)
  if cd.kind != "webauthn.create" {
    raise TypeMismatch
  }
  if cd.challenge != challenge.to_owned() {
    raise ChallengeMismatch
  }
  if cd.origin != policy.origin {
    raise OriginMismatch
  }
  let att = parse_attestation(attestation_raw)
  let ad = att.auth_data
  if ad.rp_id_hash != sha256(@utf8.encode(policy.rp_id[:])[:]) {
    raise RpIdMismatch
  }
  if !ad.flags.user_present {
    raise UserNotPresent
  }
  if policy.require_uv && !ad.flags.user_verified {
    raise UserNotVerified
  }
  if !ad.flags.attested_data || ad.credential_id is None {
    raise Malformed("registration missing attested credential data")
  }
  ad
}

///|
/// Verify a WebAuthn authentication assertion (`webauthn.get`).
pub fn verify_assertion(
  auth_data_raw : BytesView,
  client_data_raw : BytesView,
  signature : BytesView,
  challenge~ : StringView,
  verifier~ : &@spec.Verifier,
  policy~ : AssertionPolicy,
) -> AuthenticatorData raise Refused {
  let cd = parse_client_data(client_data_raw)
  if cd.kind != "webauthn.get" {
    raise TypeMismatch
  }
  if cd.challenge != challenge.to_owned() {
    raise ChallengeMismatch
  }
  if cd.origin != policy.origin {
    raise OriginMismatch
  }
  let ad = parse_auth_data(auth_data_raw)
  if ad.rp_id_hash != sha256(@utf8.encode(policy.rp_id[:])[:]) {
    raise RpIdMismatch
  }
  if !ad.flags.user_present {
    raise UserNotPresent
  }
  if policy.require_uv && !ad.flags.user_verified {
    raise UserNotVerified
  }
  if (ad.sign_count != 0U || policy.prev_sign_count != 0U) &&
    ad.sign_count <= policy.prev_sign_count {
    raise SignCountRollback
  }
  let cd_hash = sha256(client_data_raw)
  let signed = Buffer()
  signed.write_bytesview(auth_data_raw)
  signed.write_bytesview(cd_hash[:])
  if !verifier.verify(signed.to_bytes()[:], signature) {
    raise Signature
  }
  ad
}

///|
/// Encode a WebAuthn challenge bytes slice as unpadded base64url.
pub fn encode_challenge(bytes : BytesView) -> String {
  @base64.encode(bytes, kind=Url, padding=false)
}
