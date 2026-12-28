// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// PASETO v4 (`v4.local` and `v4.public`) with PAE pre-authentication encoding.

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Key
  Signature
  FooterMismatch
}

///|
/// PASETO Pre-Authentication Encoding (PAE) with LE64 lengths.
pub fn pae(pieces : ArrayView[BytesView]) -> Bytes {
  let out = Buffer()
  write_le64(out, pieces.length().to_int64())
  for p in pieces {
    write_le64(out, p.length().to_int64())
    out.write_bytesview(p)
  }
  out.to_bytes()
}

///|
fn write_le64(buf : Buffer, n : Int64) -> Unit {
  for i in 0..<8 {
    buf.write_byte(((n >> (i * 8)) & 0xffL).to_byte())
  }
}

///|
/// Encrypt a payload as a `v4.local` token using XChaCha20-Poly1305.
pub fn v4_encrypt(
  plain : BytesView,
  key~ : BytesView,
  nonce~ : BytesView,
  footer~ : BytesView = b"",
  implicit~ : BytesView = b"",
) -> String raise Refused {
  if key.length() != 32 {
    raise Key
  }
  if nonce.length() != 24 {
    raise Malformed("v4.local nonce must be 24 bytes")
  }
  let hdr = b"v4.local."
  let aad = pae([hdr[:], nonce, footer, implicit])
  let aead = @xchacha.XChaChaPoly::new(key) catch { _ => raise Key }
  let ct = aead.seal(nonce~, plain~, aad=aad[:])
  let body = Buffer()
  body.write_bytesview(nonce)
  body.write_bytesview(ct[:])
  let tok = "v4.local." +
    @base64.encode(body.to_bytes()[:], kind=Url, padding=false)
  if footer.length() > 0 {
    tok + "." + @base64.encode(footer, kind=Url, padding=false)
  } else {
    tok
  }
}

///|
/// Decrypt a `v4.local` token.
pub fn v4_decrypt(
  token : StringView,
  key~ : BytesView,
  footer~ : BytesView = b"",
  implicit~ : BytesView = b"",
) -> Bytes raise Refused {
  if key.length() != 32 {
    raise Key
  }
  let (payload_b64, got_footer) = split_token(token, "v4.local.")
  if footer.length() > 0 && got_footer != footer.to_owned() {
    raise FooterMismatch
  }
  let raw = @base64.decode(payload_b64[:], kind=Url) catch {
    _ => raise Malformed("invalid base64url payload")
  }
  if raw.length() < 40 {
    raise Malformed("v4.local payload too short")
  }
  let nonce = raw[:24]
  let ct = raw[24:]
  let hdr = b"v4.local."
  let aad = pae([hdr[:], nonce, got_footer[:], implicit])
  let aead = @xchacha.XChaChaPoly::new(key) catch { _ => raise Key }
  aead.open(nonce~, cipher=ct, aad=aad[:]) catch {
    _ => raise Signature
  }
}

///|
/// Sign a payload as a `v4.public` token using Ed25519.
pub fn v4_sign(
  payload : BytesView,
  signer~ : @ed25519.PrivateKey,
  footer~ : BytesView = b"",
  implicit~ : BytesView = b"",
) -> String {
  let hdr = b"v4.public."
  let m2 = pae([hdr[:], payload, footer, implicit])
  let sig = signer.sign(m2[:])
  let body = Buffer()
  body.write_bytesview(payload)
  body.write_bytesview(sig[:])
  let tok = "v4.public." +
    @base64.encode(body.to_bytes()[:], kind=Url, padding=false)
  if footer.length() > 0 {
    tok + "." + @base64.encode(footer, kind=Url, padding=false)
  } else {
    tok
  }
}

///|
/// Verify a `v4.public` token using Ed25519.
pub fn v4_verify(
  token : StringView,
  verifier~ : @ed25519.PublicKey,
  footer~ : BytesView = b"",
  implicit~ : BytesView = b"",
) -> Bytes raise Refused {
  let (payload_b64, got_footer) = split_token(token, "v4.public.")
  if footer.length() > 0 && got_footer != footer.to_owned() {
    raise FooterMismatch
  }
  let raw = @base64.decode(payload_b64[:], kind=Url) catch {
    _ => raise Malformed("invalid base64url payload")
  }
  if raw.length() < 64 {
    raise Malformed("v4.public payload too short")
  }
  let msg = raw[:raw.length() - 64]
  let sig = raw[raw.length() - 64:]
  let hdr = b"v4.public."
  let m2 = pae([hdr[:], msg, got_footer[:], implicit])
  if !verifier.verify(m2[:], sig) {
    raise Signature
  }
  msg.to_owned()
}

///|
fn split_token(
  token : StringView,
  prefix : String,
) -> (String, Bytes) raise Refused {
  guard token.strip_prefix(prefix) is Some(rest) else {
    raise Malformed("expected prefix " + prefix)
  }
  let s = rest.to_owned()
  match s.find(".") {
    Some(i) => {
      let body = s[:i].to_owned()
      let foot = @base64.decode(s[i + 1:], kind=Url) catch {
        _ => raise Malformed("invalid base64url footer")
      }
      (body, foot)
    }
    None => (s, b"")
  }
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}
