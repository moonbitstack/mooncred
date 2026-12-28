// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// `otpauth://` URI encoding/parsing and constant-time hashed MFA recovery codes.

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Unsupported(String)
}

///|
#derive(Eq, Debug)
pub(all) enum Kind {
  Totp
  Hotp
}

///|
#derive(Eq, Debug)
pub(all) struct OtpUri {
  kind : Kind
  label : String
  secret : Bytes
  issuer : String?
  digits : Int32
  period : UInt64
  counter : UInt64
}

///|
/// Format an `OtpUri` as an `otpauth://` provisioning URI.
pub fn OtpUri::to_uri(self : OtpUri) -> String {
  let k = match self.kind {
    Totp => "totp"
    Hotp => "hotp"
  }
  let sec = @base32.encode(self.secret[:], padding=false)
  let out = StringBuilder()
  out.write_string("otpauth://")
  out.write_string(k)
  out.write_char('/')
  out.write_string(self.label)
  out.write_string("?secret=")
  out.write_string(sec)
  if self.issuer is Some(iss) {
    out.write_string("&issuer=")
    out.write_string(iss)
  }
  out.write_string("&digits=")
  out.write_string(self.digits.to_string())
  match self.kind {
    Totp => {
      out.write_string("&period=")
      out.write_string(self.period.to_string())
    }
    Hotp => {
      out.write_string("&counter=")
      out.write_string(self.counter.to_string())
    }
  }
  out.to_string()
}

///|
/// Parse an `otpauth://totp/...` or `otpauth://hotp/...` URI.
pub fn OtpUri::parse(uri : StringView) -> OtpUri raise Refused {
  guard uri.strip_prefix("otpauth://") is Some(rest) else {
    raise Malformed("missing otpauth:// scheme")
  }
  let s = rest.to_owned()
  guard s.split_once("/") is Some((kind_s, after_kind)) else {
    raise Malformed("missing label after otpauth kind")
  }
  let kind : Kind = match kind_s.to_owned() {
    "totp" => Totp
    "hotp" => Hotp
    other => raise Unsupported("unsupported otpauth kind: " + other)
  }
  let after_s = after_kind.to_owned()
  let (label, query) = match after_s.split_once("?") {
    Some((l, q)) => (l.to_owned(), q.to_owned())
    None => raise Malformed("otpauth URI missing query parameters")
  }
  let mut secret_opt : Bytes? = None
  let mut issuer : String? = None
  let mut digits = 6
  let mut period = 30UL
  let mut counter = 0UL
  for pair in query.split("&") {
    let p = pair.to_owned()
    if p.split_once("=") is Some((k, v)) {
      let key = k.to_owned()
      let val = v.to_owned()
      match key {
        "secret" => {
          let raw = @base32.decode(val[:]) catch {
            _ => raise Malformed("invalid base32 secret")
          }
          secret_opt = Some(raw)
        }
        "issuer" => issuer = Some(val)
        "digits" => digits = parse_int(val)
        "period" => period = parse_int(val).to_uint64()
        "counter" => counter = parse_int(val).to_uint64()
        _ => ()
      }
    }
  }
  guard secret_opt is Some(secret) else {
    raise Malformed("otpauth URI missing secret")
  }
  { kind, label, secret, issuer, digits, period, counter, }
}

///|
fn parse_int(s : String) -> Int32 raise Refused {
  if s.length() == 0 {
    raise Malformed("empty integer parameter")
  }
  let mut acc = 0
  for c in s {
    let n = c.to_int()
    if n < 0x30 || n > 0x39 {
      raise Malformed("invalid integer parameter")
    }
    acc = acc * 10 + (n - 0x30)
  }
  acc
}

///|
/// Verify a TOTP code against this URI's secret using `@mooncrypt/otp`.
pub fn OtpUri::verify_totp(
  self : OtpUri,
  code : StringView,
  now~ : UInt64,
  skew~ : Int32 = 1,
) -> Bool {
  let d : @cotp.Digits = match self.digits {
    7 => Seven
    8 => Eight
    9 => Nine
    _ => Six
  }
  @cotp.Otp::new(self.secret[:], digits=d).confirm(
    code,
    now,
    skew~,
    step=self.period,
  )
}

///|
/// Salted SHA-256 hashed single-use MFA recovery codes.
pub struct RecoverySet {
  salt : Bytes
  hashes : Array[Bytes]
  used : Array[Bool]
}

///|
fn hash_code(salt : BytesView, code : StringView) -> Bytes {
  let h = @sha2.Hasher::new(kind=Sha256)
  h.write(salt)
  h.write(@utf8.encode(code)[:])
  h.finish()
}

///|
/// Create a `RecoverySet` from plaintext one-time recovery codes and a caller salt.
pub fn RecoverySet::new(
  codes : ArrayView[String],
  salt~ : BytesView,
) -> RecoverySet {
  let hashes : Array[Bytes] = []
  let used : Array[Bool] = []
  for c in codes {
    hashes.push(hash_code(salt, c[:]))
    used.push(false)
  }
  { salt: salt.to_owned(), hashes, used, }
}

///|
/// Constant-time single-use consumption; returns `true` only on the first valid use.
pub fn RecoverySet::consume(self : RecoverySet, code : StringView) -> Bool {
  let cand = hash_code(self.salt[:], code)
  let mut matched = -1
  for i in 0..<self.hashes.length() {
    if !self.used[i] && @spec.eq(self.hashes[i][:], cand[:]) {
      matched = i
    }
  }
  if matched >= 0 {
    self.used[matched] = true
    true
  } else {
    false
  }
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
pub extend OtpUri with Eq::{equal, not_equal}

///|
pub extend OtpUri with Debug::{to_repr}
