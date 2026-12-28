// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// PASERK serialization (`k4.local`, `k4.secret`, `k4.public`, `k4.lid`, `k4.pid`).

///|
#derive(Eq, Debug)
pub(all) enum Paserk {
  Local(Bytes)
  Secret(Bytes)
  Public(Bytes)
  Lid(String)
  Pid(String)
}

///|
/// Format a `Paserk` value as its string representation.
pub fn Paserk::format(self : Paserk) -> String {
  match self {
    Local(k) => "k4.local." + @base64.encode(k[:], kind=Url, padding=false)
    Secret(k) => "k4.secret." + @base64.encode(k[:], kind=Url, padding=false)
    Public(k) => "k4.public." + @base64.encode(k[:], kind=Url, padding=false)
    Lid(id) => "k4.lid." + id
    Pid(id) => "k4.pid." + id
  }
}

///|
/// Parse a PASERK string.
pub fn Paserk::parse(text : StringView) -> Paserk raise Refused {
  if text.strip_prefix("k4.local.") is Some(rest) {
    let k = @base64.decode(rest, kind=Url) catch {
      _ => raise Malformed("invalid k4.local base64url")
    }
    return Local(k)
  }
  if text.strip_prefix("k4.secret.") is Some(rest) {
    let k = @base64.decode(rest, kind=Url) catch {
      _ => raise Malformed("invalid k4.secret base64url")
    }
    return Secret(k)
  }
  if text.strip_prefix("k4.public.") is Some(rest) {
    let k = @base64.decode(rest, kind=Url) catch {
      _ => raise Malformed("invalid k4.public base64url")
    }
    return Public(k)
  }
  if text.strip_prefix("k4.lid.") is Some(rest) {
    return Lid(rest.to_owned())
  }
  if text.strip_prefix("k4.pid.") is Some(rest) {
    return Pid(rest.to_owned())
  }
  raise Malformed("unknown PASERK prefix")
}

///|
/// Compute the `k4.lid` or `k4.pid` BLAKE2b-264 identifier of a `k4.local` / `k4.public` key.
pub fn Paserk::id(self : Paserk) -> Paserk raise Refused {
  match self {
    Local(_) => {
      let msg = @utf8.encode("k4.lid." + self.format())
      let dg = @blake2.hash(msg[:], kind=Blake2b, len=33)
      Lid(@base64.encode(dg[:], kind=Url, padding=false))
    }
    Public(_) => {
      let msg = @utf8.encode("k4.pid." + self.format())
      let dg = @blake2.hash(msg[:], kind=Blake2b, len=33)
      Pid(@base64.encode(dg[:], kind=Url, padding=false))
    }
    _ => raise Malformed("only k4.local and k4.public have deterministic IDs")
  }
}

///|
pub extend Paserk with Eq::{equal, not_equal}

///|
pub extend Paserk with Debug::{to_repr}
