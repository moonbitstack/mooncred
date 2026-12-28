// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 6962 Certificate Transparency v1 Signed Certificate Timestamp (SCT) verification.

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  UnknownLog
  Signature
  InsufficientLogs(want~ : Int32, got~ : Int32)
}

///|
#derive(Eq, Debug)
pub(all) struct Sct {
  version : Int32
  log_id : Bytes
  timestamp : UInt64
  extensions : Bytes
  hash_alg : Int32
  sig_alg : Int32
  signature : Bytes
}

///|
pub(all) struct CtLog {
  id : Bytes
  operator : String
  verifier : &@spec.Verifier
}

///|
pub(all) struct CtPolicy {
  min_operators : Int32
}

///|
fn read_u16(b : BytesView, off : Int32) -> Int32 {
  (b[off].to_int() << 8) | b[off + 1].to_int()
}

///|
fn read_u64(b : BytesView, off : Int32) -> UInt64 {
  let mut out = 0UL
  for i in 0..<8 {
    out = (out << 8) | b[off + i].to_uint64()
  }
  out
}

///|
/// Parse a single TLS-encoded RFC 6962 v1 SCT.
pub fn parse_sct(raw : BytesView) -> Sct raise Refused {
  if raw.length() < 47 {
    raise Malformed("SCT too short")
  }
  let version = raw[0].to_int()
  if version != 0 {
    raise Malformed("unsupported SCT version")
  }
  let log_id = raw[1:33].to_owned()
  let timestamp = read_u64(raw, 33)
  let ext_len = read_u16(raw, 41)
  let ext_end = 43 + ext_len
  if raw.length() < ext_end + 4 {
    raise Malformed("SCT extensions truncated")
  }
  let extensions = raw[43:ext_end].to_owned()
  let hash_alg = raw[ext_end].to_int()
  let sig_alg = raw[ext_end + 1].to_int()
  let sig_len = read_u16(raw, ext_end + 2)
  let sig_end = ext_end + 4 + sig_len
  if raw.length() < sig_end {
    raise Malformed("SCT signature truncated")
  }
  let signature = raw[ext_end + 4:sig_end].to_owned()
  { version, log_id, timestamp, extensions, hash_alg, sig_alg, signature, }
}

///|
/// Parse a TLS `SignedCertificateTimestampList` (RFC 6962 §3.3).
pub fn parse_sct_list(raw : BytesView) -> Array[Sct] raise Refused {
  if raw.length() < 2 {
    raise Malformed("SCT list too short")
  }
  let total = read_u16(raw, 0)
  if raw.length() != 2 + total {
    raise Malformed("SCT list length mismatch")
  }
  let out : Array[Sct] = []
  let mut off = 2
  while off < raw.length() {
    if off + 2 > raw.length() {
      raise Malformed("SCT list item length truncated")
    }
    let len = read_u16(raw, off)
    let stop = off + 2 + len
    if stop > raw.length() {
      raise Malformed("SCT list item truncated")
    }
    out.push(parse_sct(raw[off + 2:stop]))
    off = stop
  }
  out
}

///|
/// Build the RFC 6962 §3.2 digitally-signed struct for an X.509 certificate entry.
pub fn sct_signed_input(
  sct : Sct,
  cert_der : BytesView,
  issuer_key_hash? : BytesView,
) -> Bytes {
  let out = Buffer()
  out.write_byte(sct.version.to_byte())
  out.write_byte(b'\x00') // certificate_timestamp
  for i in 0..<8 {
    let shift = (7 - i) * 8
    out.write_byte(((sct.timestamp >> shift) & 0xffUL).to_byte())
  }
  match issuer_key_hash {
    Some(ikh) => {
      out.write_byte(b'\x00')
      out.write_byte(b'\x01') // precert_entry
      out.write_bytesview(ikh)
    }
    None => {
      out.write_byte(b'\x00')
      out.write_byte(b'\x00') // x509_entry
    }
  }
  let len = cert_der.length()
  out.write_byte(((len >> 16) & 0xff).to_byte())
  out.write_byte(((len >> 8) & 0xff).to_byte())
  out.write_byte((len & 0xff).to_byte())
  out.write_bytesview(cert_der)
  let elen = sct.extensions.length()
  out.write_byte(((elen >> 8) & 0xff).to_byte())
  out.write_byte((elen & 0xff).to_byte())
  out.write_bytesview(sct.extensions[:])
  out.to_bytes()
}

///|
/// Verify a single SCT against a known list of CT logs.
pub fn verify_sct(
  sct : Sct,
  cert_der : BytesView,
  issuer_key_hash? : BytesView,
  logs~ : Array[CtLog],
) -> String raise Refused {
  let mut found : CtLog? = None
  for log in logs {
    if log.id == sct.log_id {
      found = Some(log)
      break
    }
  }
  guard found is Some(log) else { raise UnknownLog }
  let input = sct_signed_input(sct, cert_der, issuer_key_hash?)
  if !log.verifier.verify(input[:], sct.signature[:]) {
    raise Signature
  }
  log.operator
}

///|
/// Verify that a set of SCTs satisfies the minimum distinct operator policy.
pub fn verify_sct_policy(
  scts : ArrayView[Sct],
  cert_der : BytesView,
  issuer_key_hash? : BytesView,
  logs~ : Array[CtLog],
  policy~ : CtPolicy = { min_operators: 2, },
) -> Array[String] raise Refused {
  let ops : Array[String] = []
  for sct in scts {
    let op = verify_sct(sct, cert_der, issuer_key_hash?, logs~) catch {
      _ => continue
    }
    if !ops.contains(op) {
      ops.push(op)
    }
  }
  if ops.length() < policy.min_operators {
    raise InsufficientLogs(want=policy.min_operators, got=ops.length())
  }
  ops
}

///|
/// Compute the RFC 6962 log ID (SHA-256 of the log's SubjectPublicKeyInfo DER).
pub fn log_id_of(spki_der : BytesView) -> Bytes {
  let h = @sha2.Hasher::new(kind=Sha256)
  h.write(spki_der)
  h.finish()
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Sct with Eq::{equal, not_equal}

///|
pub extend Sct with Debug::{to_repr}
