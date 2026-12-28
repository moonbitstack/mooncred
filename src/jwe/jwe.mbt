// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Unsupported(String)
  Key
}

///|
#derive(Eq, Debug)
pub(all) enum Enc {
  A128Gcm
  A192Gcm
  A256Gcm
  A128CbcHs256
  A192CbcHs384
  A256CbcHs512
}

///|
pub fn Enc::name(self : Enc) -> String {
  match self {
    A128Gcm => "A128GCM"
    A192Gcm => "A192GCM"
    A256Gcm => "A256GCM"
    A128CbcHs256 => "A128CBC-HS256"
    A192CbcHs384 => "A192CBC-HS384"
    A256CbcHs512 => "A256CBC-HS512"
  }
}

///|
pub fn Enc::of(name : StringView) -> Enc raise Refused {
  match name {
    "A128GCM" => A128Gcm
    "A192GCM" => A192Gcm
    "A256GCM" => A256Gcm
    "A128CBC-HS256" => A128CbcHs256
    "A192CBC-HS384" => A192CbcHs384
    "A256CBC-HS512" => A256CbcHs512
    _ => raise Unsupported("content encryption " + name.to_owned())
  }
}

///|
pub extend Enc with Eq::{equal, not_equal}

///|
pub extend Enc with Debug::{to_repr}

///|
fn Enc::key_size(self : Enc) -> Int32 {
  match self {
    A128Gcm => 16
    A192Gcm => 24
    A256Gcm => 32
    A128CbcHs256 => 32
    A192CbcHs384 => 48
    A256CbcHs512 => 64
  }
}

///|
fn Enc::iv_size(self : Enc) -> Int32 {
  match self {
    A128Gcm | A192Gcm | A256Gcm => 12
    _ => 16
  }
}

///|
fn Enc::tag_size(self : Enc) -> Int32 {
  match self {
    A128Gcm | A192Gcm | A256Gcm => 16
    A128CbcHs256 => 16
    A192CbcHs384 => 24
    A256CbcHs512 => 32
  }
}

///|
fn squeeze(plain : BytesView) -> Bytes {
  @deflate.deflate(plain)
}

///|
/// Streaming-bounded DEFLATE inflation for `zip: DEF` (prevents decompression bombs).
fn loosen(
  plain : Bytes,
  fields : Map[String, Json],
  limit? : Int32,
) -> Bytes raise Refused {
  match fields.get("zip") {
    Some(String("DEF")) => {
      let max = limit.unwrap_or(policy.max_decompressed_bytes)
      let reader = @deflate.Reader::new(limit=max)
      let out = Buffer()
      let chunk_size = 4096
      let mut off = 0
      while off < plain.length() {
        let stop = if off + chunk_size < plain.length() {
          off + chunk_size
        } else {
          plain.length()
        }
        let part = reader.push(plain[off:stop]) catch {
          _ => raise Malformed("the payload exceeds the decompression limit")
        }
        if out.length() + part.length() > max {
          raise Malformed("the payload exceeds the decompression limit")
        }
        out.write_bytesview(part[:])
        off = stop
      }
      let tail = reader.finish() catch {
        _ => raise Malformed("the payload does not inflate")
      }
      if out.length() + tail.length() > max {
        raise Malformed("the payload exceeds the decompression limit")
      }
      out.write_bytesview(tail[:])
      out.to_bytes()
    }
    Some(String(other)) => raise Unsupported("compression " + other)
    Some(_) => raise Malformed("zip is a string")
    None => plain
  }
}

///|
fn object_of(raw : Bytes, what : String) -> Map[String, Json] raise Refused {
  let text = @utf8.decode(raw) catch {
    _ => raise Malformed("the \{what} is not UTF-8")
  }
  let value = @json.loads(text[:]) catch {
    _ => raise Malformed("the \{what} is not JSON")
  }
  match value {
    Object(fields) => fields
    _ => raise Malformed("the \{what} is not an object")
  }
}

///|
fn named_alg(fields : Map[String, Json]) -> Alg raise Refused {
  match fields.get("alg") {
    Some(String(name)) => Alg::of(name[:])
    _ => raise Malformed("the header names no algorithm")
  }
}

///|
fn named_enc(fields : Map[String, Json]) -> Enc raise Refused {
  match fields.get("enc") {
    Some(String(name)) => Enc::of(name[:])
    _ => raise Malformed("the header names no content encryption")
  }
}

///|
fn b64(bytes : BytesView) -> String {
  @base64.encode(bytes, kind=Url, padding=false)
}

///|
fn b64_decode(text : StringView) -> Bytes raise Refused {
  @base64.decode(text, kind=Url) catch {
    _ => raise Malformed("a part that is not base64url")
  }
}

///|
fn split(text : StringView) -> Array[String] {
  let out : Array[String] = []
  let part = StringBuilder()
  for c in text {
    if c == '.' {
      out.push(part.to_string())
      part.reset()
    } else {
      part.write_char(c)
    }
  }
  out.push(part.to_string())
  out
}

///|
fn same(a : BytesView, b : BytesView) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut diff = 0
  for i in 0..<a.length() {
    diff = diff | (a[i].to_int() ^ b[i].to_int())
  }
  diff == 0
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}
