// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A GeneralName (RFC 5280 §4.2.1.6). In a name constraint an `Ip` is an address followed by its
/// mask (8 or 32 octets); in a subjectAltName it is the bare address.
#derive(Eq, Debug)
pub(all) enum GeneralName {
  Dns(String)
  Email(String)
  Uri(String)
  Ip(Bytes)
  Dir(Name)
  Named(Int32, Bytes)
}

///|
/// A NameConstraints (RFC 5280 §4.2.1.10).
#derive(Eq, Debug)
pub(all) struct Constraints {
  permitted : Array[GeneralName]
  excluded : Array[GeneralName]
}

///|
fn read_general(
  g : @asn1.Tlv,
  constraint~ : Bool,
) -> GeneralName raise @asn1.Refused {
  if (g.tag & 0xc0) != 0x80 {
    raise @asn1.Malformed("GeneralName is not context-tagged")
  }
  match g.tag & 0x1f {
    1 => Email(@asn1.ascii(g.value))
    2 => Dns(@asn1.ascii(g.value))
    4 => {
      if g.tag != 0xa4 {
        raise @asn1.Malformed("directoryName is not EXPLICIT-tagged")
      }
      Dir(read_name(@asn1.only(g.value)))
    }
    6 => Uri(@asn1.ascii(g.value))
    7 => {
      let ok = if constraint {
        g.value.length() == 8 || g.value.length() == 32
      } else {
        g.value.length() == 4 || g.value.length() == 16
      }
      if !ok {
        raise @asn1.Malformed("iPAddress has the wrong length")
      }
      Ip(g.value.to_owned())
    }
    n => Named(n, g.value.to_owned())
  }
}

///|
fn read_san(v : BytesView) -> Array[GeneralName] raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("subjectAltName is not a SEQUENCE")
  }
  let out = seq.items().map(g => read_general(g, constraint=false))
  if out.length() == 0 {
    raise @asn1.Malformed("empty subjectAltName")
  }
  out
}

///|
fn read_subtrees(t : @asn1.Tlv) -> Array[GeneralName] raise @asn1.Refused {
  let out : Array[GeneralName] = []
  for s in t.items() {
    if s.tag != 0x30 {
      raise @asn1.Malformed("GeneralSubtree is not a SEQUENCE")
    }
    let parts = s.items()
    if parts.length() != 1 {
      raise @asn1.Malformed("GeneralSubtree sets minimum or maximum")
    }
    out.push(read_general(parts[0], constraint=true))
  }
  if out.length() == 0 {
    raise @asn1.Malformed("empty GeneralSubtrees")
  }
  out
}

///|
fn read_constraints(v : BytesView) -> Constraints raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("nameConstraints is not a SEQUENCE")
  }
  let mut permitted = []
  let mut excluded = []
  let items = seq.items()
  if items.length() == 0 {
    raise @asn1.Malformed("empty nameConstraints")
  }
  let mut prev = -1
  for f in items {
    let n = f.tag & 0x1f
    if (f.tag & 0xe0) != 0xa0 || n > 1 || n <= prev {
      raise @asn1.Malformed("unexpected field in nameConstraints")
    }
    prev = n
    if n == 0 {
      permitted = read_subtrees(f)
    } else {
      excluded = read_subtrees(f)
    }
  }
  { permitted, excluded, }
}

///|
fn read_aia(v : BytesView) -> Array[String] raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("authorityInfoAccess is not a SEQUENCE")
  }
  let out : Array[String] = []
  for item in seq.items() {
    let parts = item.items()
    if parts.length() == 2 && parts[1].tag == 0x86 {
      out.push(@asn1.ascii(parts[1].value))
    }
  }
  out
}

///|
fn read_crldp(v : BytesView) -> Array[String] raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("cRLDistributionPoints is not a SEQUENCE")
  }
  let out : Array[String] = []
  for dp in seq.items() {
    for f in dp.items() {
      if f.tag == 0xa0 {
        for inner in f.items() {
          if inner.tag == 0xa0 {
            for g in inner.items() {
              if g.tag == 0x86 {
                out.push(@asn1.ascii(g.value))
              }
            }
          }
        }
      }
    }
  }
  out
}

///|
fn read_policies(v : BytesView) -> Array[String] raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("certificatePolicies is not a SEQUENCE")
  }
  let out : Array[String] = []
  for item in seq.items() {
    let parts = item.items()
    if parts.length() >= 1 && parts[0].tag == 0x06 {
      out.push(parts[0].oid())
    }
  }
  out
}

///|
fn name_der(g : GeneralName) -> Bytes raise @asn1.Refused {
  match g {
    Dns(s) => @asn1.tlv(0x82, ascii_of(s))
    Email(s) => @asn1.tlv(0x81, ascii_of(s))
    Uri(s) => @asn1.tlv(0x86, ascii_of(s))
    Ip(a) => @asn1.tlv(0x87, a)
    Dir(n) => @asn1.tlv(0xa4, n.raw)
    Named(k, v) => @asn1.tlv(0x80 | k, v)
  }
}

///|
fn ascii_of(s : String) -> Bytes raise @asn1.Refused {
  let out = Buffer()
  for c in s {
    let n = c.to_int()
    if n >= 0x80 {
      raise @asn1.Malformed("a non-ASCII character in an IA5String")
    }
    out.write_byte(n.to_byte())
  }
  out.to_bytes()
}

///|
fn magnitude(n : Int32) -> Bytes {
  let out = Buffer()
  let mut m = n
  let digits : Array[Byte] = []
  if m == 0 {
    digits.push(b'\x00')
  }
  while m > 0 {
    digits.push((m % 256).to_byte())
    m = m / 256
  }
  for i in 0..<digits.length() {
    out.write_byte(digits[digits.length() - 1 - i])
  }
  out.to_bytes()
}

///|
pub extend GeneralName with Debug::{to_repr}

///|
pub extend GeneralName with Eq::{not_equal, equal}

///|
pub extend Constraints with Debug::{to_repr}

///|
pub extend Constraints with Eq::{not_equal, equal}
