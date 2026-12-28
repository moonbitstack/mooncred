// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// OpenSSH PROTOCOL.certkeys (`ssh-ed25519-cert-v01@openssh.com`) parsing, issuing, and verification.

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Signature
  Expired
  Premature
  PrincipalMismatch
  TypeMismatch
  SourceDenied
}

///|
#derive(Eq, Debug)
pub(all) enum CertType {
  User
  Host
}

///|
#derive(Eq, Debug)
pub(all) struct SshCert {
  key_type : String
  nonce : Bytes
  pub_key : Bytes
  serial : UInt64
  cert_type : CertType
  key_id : String
  valid_principals : Array[String]
  valid_after : UInt64
  valid_before : UInt64
  critical_options : Map[String, String]
  extensions : Map[String, String]
  ca_key : Bytes
  signed_body : Bytes
  signature : Bytes
}

///|
fn put_u32(buf : Buffer, n : UInt32) -> Unit {
  buf.write_byte(((n >> 24) & 0xffU).to_byte())
  buf.write_byte(((n >> 16) & 0xffU).to_byte())
  buf.write_byte(((n >> 8) & 0xffU).to_byte())
  buf.write_byte((n & 0xffU).to_byte())
}

///|
fn put_u64(buf : Buffer, n : UInt64) -> Unit {
  for i in 0..<8 {
    buf.write_byte(((n >> ((7 - i) * 8)) & 0xffUL).to_byte())
  }
}

///|
fn put_bytes(buf : Buffer, b : BytesView) -> Unit {
  put_u32(buf, b.length().reinterpret_as_uint())
  buf.write_bytesview(b)
}

///|
fn put_str(buf : Buffer, s : StringView) -> Unit {
  put_bytes(buf, @utf8.encode(s)[:])
}

///|
fn read_u32(b : BytesView, off : Ref[Int32]) -> UInt32 raise Refused {
  if off.val + 4 > b.length() {
    raise Malformed("unexpected EOF reading u32")
  }
  let v = (b[off.val].to_uint() << 24) |
    (b[off.val + 1].to_uint() << 16) |
    (b[off.val + 2].to_uint() << 8) |
    b[off.val + 3].to_uint()
  off.val += 4
  v
}

///|
fn read_u64(b : BytesView, off : Ref[Int32]) -> UInt64 raise Refused {
  if off.val + 8 > b.length() {
    raise Malformed("unexpected EOF reading u64")
  }
  let mut v = 0UL
  for i in 0..<8 {
    v = (v << 8) | b[off.val + i].to_uint64()
  }
  off.val += 8
  v
}

///|
fn read_bytes(b : BytesView, off : Ref[Int32]) -> Bytes raise Refused {
  let n = read_u32(b, off).reinterpret_as_int()
  if n < 0 || off.val + n > b.length() {
    raise Malformed("unexpected EOF reading bytes")
  }
  let out = b[off.val:off.val + n].to_owned()
  off.val += n
  out
}

///|
fn read_str(b : BytesView, off : Ref[Int32]) -> String raise Refused {
  let raw = read_bytes(b, off)
  @utf8.decode(raw[:]) catch {
    _ => raise Malformed("invalid UTF-8 string in SSH cert")
  }
}

///|
fn read_map(
  b : BytesView,
  off : Ref[Int32],
) -> Map[String, String] raise Refused {
  let raw = read_bytes(b, off)
  let inner : Ref[Int32] = { val: 0, }
  let out : Map[String, String] = Map([])
  while inner.val < raw.length() {
    let k = read_str(raw[:], inner)
    let v = read_str(raw[:], inner)
    out[k] = v
  }
  out
}

///|
fn encode_map(m : Map[String, String]) -> Bytes {
  let buf = Buffer()
  for k, v in m {
    put_str(buf, k[:])
    put_str(buf, v[:])
  }
  buf.to_bytes()
}

///|
/// Issue an `ssh-ed25519-cert-v01@openssh.com` certificate signed by an Ed25519 CA key.
pub fn issue(
  pub_key~ : BytesView,
  ca_signer~ : @ed25519.PrivateKey,
  nonce~ : BytesView,
  serial~ : UInt64,
  cert_type~ : CertType,
  key_id~ : String,
  valid_principals~ : Array[String],
  valid_after~ : UInt64,
  valid_before~ : UInt64,
  critical_options~ : Map[String, String] = Map([]),
  extensions~ : Map[String, String] = Map([]),
) -> Bytes {
  let body = Buffer()
  put_str(body, "ssh-ed25519-cert-v01@openssh.com")
  put_bytes(body, nonce)
  put_bytes(body, pub_key)
  put_u64(body, serial)
  put_u32(
    body,
    match cert_type {
      User => 1U
      Host => 2U
    },
  )
  put_str(body, key_id[:])
  let princ_buf = Buffer()
  for p in valid_principals {
    put_str(princ_buf, p[:])
  }
  put_bytes(body, princ_buf.to_bytes()[:])
  put_u64(body, valid_after)
  put_u64(body, valid_before)
  put_bytes(body, encode_map(critical_options)[:])
  put_bytes(body, encode_map(extensions)[:])
  put_bytes(body, b"") // reserved
  let ca_blob = Buffer()
  put_str(ca_blob, "ssh-ed25519")
  put_bytes(body, ca_blob.to_bytes()[:])
  let ca_pub_buf = Buffer()
  put_str(ca_pub_buf, "ssh-ed25519")
  put_bytes(ca_pub_buf, ca_signer.public().bytes()[:])
  ignore(ca_pub_buf)
  let signed = body.to_bytes()
  let sig = ca_signer.sign(signed[:])
  let full = Buffer()
  full.write_bytesview(signed[:])
  let sig_blob = Buffer()
  put_str(sig_blob, "ssh-ed25519")
  put_bytes(sig_blob, sig[:])
  put_bytes(full, sig_blob.to_bytes()[:])
  full.to_bytes()
}

///|
/// Parse an OpenSSH `ssh-ed25519-cert-v01@openssh.com` binary blob.
pub fn parse(raw : BytesView) -> SshCert raise Refused {
  let off : Ref[Int32] = { val: 0, }
  let key_type = read_str(raw, off)
  let nonce = read_bytes(raw, off)
  let pub_key = read_bytes(raw, off)
  let serial = read_u64(raw, off)
  let ct_num = read_u32(raw, off)
  let cert_type : CertType = match ct_num {
    1U => User
    2U => Host
    _ => raise Malformed("unknown SSH cert type")
  }
  let key_id = read_str(raw, off)
  let princ_raw = read_bytes(raw, off)
  let poff : Ref[Int32] = { val: 0, }
  let valid_principals : Array[String] = []
  while poff.val < princ_raw.length() {
    valid_principals.push(read_str(princ_raw[:], poff))
  }
  let valid_after = read_u64(raw, off)
  let valid_before = read_u64(raw, off)
  let critical_options = read_map(raw, off)
  let extensions = read_map(raw, off)
  ignore(read_bytes(raw, off)) // reserved
  let ca_key = read_bytes(raw, off)
  let body_end = off.val
  let sig_blob = read_bytes(raw, off)
  let soff : Ref[Int32] = { val: 0, }
  ignore(read_str(sig_blob[:], soff))
  let signature = read_bytes(sig_blob[:], soff)
  {
    key_type,
    nonce,
    pub_key,
    serial,
    cert_type,
    key_id,
    valid_principals,
    valid_after,
    valid_before,
    critical_options,
    extensions,
    ca_key,
    signed_body: raw[:body_end].to_owned(),
    signature,
  }
}

///|
/// Verify an OpenSSH certificate against a CA public key, principal, time, and optional source IP.
pub fn verify(
  cert : SshCert,
  ca_pub~ : @ed25519.PublicKey,
  want_type~ : CertType,
  principal~ : StringView,
  now~ : UInt64,
  source_ip? : String,
) -> Unit raise Refused {
  if cert.cert_type != want_type {
    raise TypeMismatch
  }
  if now < cert.valid_after {
    raise Premature
  }
  if now > cert.valid_before {
    raise Expired
  }
  if cert.valid_principals.length() > 0 &&
    !cert.valid_principals.contains(principal.to_owned()) {
    raise PrincipalMismatch
  }
  if cert.critical_options.get("source-address") is Some(cidr) {
    guard source_ip is Some(ip_str) else { raise SourceDenied }
    let prefix = @moonip.Prefix::parse(cidr[:]) catch {
      _ => raise Malformed("invalid source-address CIDR")
    }
    let addr = @moonip.Addr::parse(ip_str[:]) catch { _ => raise SourceDenied }
    if !prefix.contains(addr) {
      raise SourceDenied
    }
  }
  if !ca_pub.verify(cert.signed_body[:], cert.signature[:]) {
    raise Signature
  }
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend CertType with Eq::{equal, not_equal}

///|
pub extend CertType with Debug::{to_repr}
