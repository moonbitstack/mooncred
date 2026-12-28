// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// id-kp-serverAuth (RFC 5280 §4.2.1.12).
pub let eku_server_auth : String = "1.3.6.1.5.5.7.3.1"

///|
/// id-kp-clientAuth.
pub let eku_client_auth : String = "1.3.6.1.5.5.7.3.2"

///|
/// anyExtendedKeyUsage (RFC 5280 §4.2.1.12).
pub let eku_any : String = "2.5.29.37.0"

///|
/// The extensions a certificate is judged on (RFC 5280 §4.2).
#derive(Eq, Debug)
pub(all) struct Exts {
  san : Array[GeneralName]
  ca : Bool
  path_len : Int32?
  key_usage : @asn1.Bits?
  eku : Array[String]?
  ski : Bytes?
  aki : Bytes?
  constraints : Constraints?
  aia : Array[String]
  crldp : Array[String]
  policies : Array[String]
  unknown_critical : Array[String]
}

///|
let no_exts : Exts = {
  san: [],
  ca: false,
  path_len: None,
  key_usage: None,
  eku: None,
  ski: None,
  aki: None,
  constraints: None,
  aia: [],
  crldp: [],
  policies: [],
  unknown_critical: [],
}

///|
fn read_basic(v : BytesView) -> (Bool, Int32?) raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("basicConstraints is not a SEQUENCE")
  }
  let items = seq.items()
  let mut i = 0
  let mut ca = false
  if i < items.length() && items[i].tag == 0x01 {
    ca = items[i].bool()
    if !ca {
      raise @asn1.Malformed("basicConstraints spells out the default cA")
    }
    i = i + 1
  }
  let mut path : Int32? = None
  if i < items.length() && items[i].tag == 0x02 {
    if !ca {
      raise @asn1.Malformed("pathLenConstraint without cA")
    }
    let n = items[i].int()
    if n < (0 : BigInt) {
      raise @asn1.Malformed("negative pathLenConstraint")
    }
    if n > (255 : BigInt) {
      raise @asn1.Unsupported("pathLenConstraint over 255")
    }
    path = Some(n.to_int())
    i = i + 1
  }
  if i != items.length() {
    raise @asn1.Malformed("unexpected field in basicConstraints")
  }
  (ca, path)
}

///|
fn read_eku(v : BytesView) -> Array[String] raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("extKeyUsage is not a SEQUENCE")
  }
  let out = seq.items().map(o => o.oid())
  if out.length() == 0 {
    raise @asn1.Malformed("empty extKeyUsage")
  }
  out
}

///|
fn read_aki(v : BytesView) -> Bytes? raise @asn1.Refused {
  let seq = @asn1.only(v)
  if seq.tag != 0x30 {
    raise @asn1.Malformed("authorityKeyIdentifier is not a SEQUENCE")
  }
  for f in seq.items() {
    if f.tag == 0x80 {
      return Some(f.value.to_owned())
    }
  }
  None
}

///|
fn read_exts(t : @asn1.Tlv) -> Exts raise @asn1.Refused {
  read_exts_body(@asn1.only(t.value))
}

///|
/// The extensions a certificate carries, from the `Extensions` SEQUENCE on its own.
pub fn exts(der : BytesView) -> Exts raise @asn1.Refused {
  read_exts_body(@asn1.only(der))
}

///|
fn read_exts_body(seq : @asn1.Tlv) -> Exts raise @asn1.Refused {
  if seq.tag != 0x30 {
    raise @asn1.Malformed("extensions are not a SEQUENCE")
  }
  let items = seq.items()
  if items.length() == 0 {
    raise @asn1.Malformed("empty extensions")
  }
  let seen : Array[String] = []
  let mut exts = no_exts
  let unknown_critical : Array[String] = []
  for e in items {
    if e.tag != 0x30 {
      raise @asn1.Malformed("extension is not a SEQUENCE")
    }
    let parts = e.items()
    if parts.length() < 2 || parts.length() > 3 {
      raise @asn1.Malformed("extension is not an id, a criticality and a value")
    }
    let oid = parts[0].oid()
    if seen.contains(oid) {
      raise @asn1.Malformed("extension " + oid + " appears twice")
    }
    seen.push(oid)
    let critical = if parts.length() == 3 {
      if !parts[1].bool() {
        raise @asn1.Malformed("extension spells out the default criticality")
      }
      true
    } else {
      false
    }
    let v = parts[parts.length() - 1].octets()
    match oid {
      "2.5.29.17" => exts = { ..exts, san: read_san(v), }
      "2.5.29.19" => {
        let (ca, path_len) = read_basic(v)
        exts = { ..exts, ca, path_len, }
      }
      "2.5.29.15" => exts = { ..exts, key_usage: Some(@asn1.only(v).bits()), }
      "2.5.29.37" => exts = { ..exts, eku: Some(read_eku(v)), }
      "2.5.29.14" =>
        exts = { ..exts, ski: Some(@asn1.only(v).octets().to_owned()), }
      "2.5.29.35" => exts = { ..exts, aki: read_aki(v), }
      "2.5.29.30" => exts = { ..exts, constraints: Some(read_constraints(v)), }
      "1.3.6.1.5.5.7.1.1" => {
        if critical {
          raise @asn1.Malformed("authorityInfoAccess must not be critical")
        }
        exts = { ..exts, aia: read_aia(v), }
      }
      "2.5.29.31" => exts = { ..exts, crldp: read_crldp(v), }
      "2.5.29.32" => exts = { ..exts, policies: read_policies(v), }
      _ => if critical { unknown_critical.push(oid) }
    }
  }
  { ..exts, unknown_critical, }
}

///|
/// An `Exts` with nothing in it.
pub fn Exts::empty() -> Exts {
  no_exts
}

///|
fn Exts::written(self : Exts) -> Unit raise @asn1.Refused {
  if self.constraints is Some(_) {
    raise @asn1.Unsupported("nameConstraints are read but not written")
  }
  if self.unknown_critical.get(0) is Some(oid) {
    raise @asn1.Unsupported("extension " + oid + " is read but not written")
  }
}

///|
/// The `Extensions` SEQUENCE for these extensions (RFC 5280 §4.2).
pub fn Exts::encode(self : Exts) -> Bytes raise @asn1.Refused {
  self.written()
  let out : Array[Bytes] = []
  if self.ca || self.path_len is Some(_) {
    let body : Array[Bytes] = []
    if self.ca {
      body.push(@asn1.tlv(0x01, b"\xff"))
    }
    match self.path_len {
      Some(n) => {
        if n < 0 || n > 255 {
          raise @asn1.Malformed("pathLenConstraint out of range")
        }
        body.push(@asn1.integer(magnitude(n)))
      }
      None => ()
    }
    out.push(extension("2.5.29.19", true, @asn1.sequence(body)))
  }
  match self.key_usage {
    Some(bits) => {
      let body : Array[Byte] = [bits.unused.to_byte()]
      let mut last = bits.bytes.length()
      while last > 1 && bits.bytes[last - 1] == b'\x00' && bits.unused == 0 {
        last = last - 1
      }
      for i in 0..<last {
        body.push(bits.bytes[i])
      }
      out.push(
        extension("2.5.29.15", true, @asn1.tlv(0x03, Bytes::from_array(body))),
      )
    }
    None => ()
  }
  match self.eku {
    Some(list) => {
      if list.length() == 0 {
        raise @asn1.Malformed("an empty extKeyUsage is not encodable")
      }
      out.push(extension("2.5.29.37", false, @asn1.sequence(list.map(oid_der))))
    }
    None => ()
  }
  if self.san.length() > 0 {
    out.push(
      extension("2.5.29.17", false, @asn1.sequence(self.san.map(name_der))),
    )
  }
  if self.aia.length() > 0 {
    let body : Array[Bytes] = []
    for uri in self.aia {
      body.push(
        @asn1.sequence([
          oid_der("1.3.6.1.5.5.7.48.1"),
          @asn1.tlv(0x86, ascii_of(uri)),
        ]),
      )
    }
    out.push(extension("1.3.6.1.5.5.7.1.1", false, @asn1.sequence(body)))
  }
  if self.crldp.length() > 0 {
    let body : Array[Bytes] = []
    for uri in self.crldp {
      let gn = @asn1.tlv(0xa0, @asn1.tlv(0x86, ascii_of(uri)))
      body.push(@asn1.sequence([@asn1.tlv(0xa0, gn)]))
    }
    out.push(extension("2.5.29.31", false, @asn1.sequence(body)))
  }
  if self.policies.length() > 0 {
    let body : Array[Bytes] = []
    for oid in self.policies {
      body.push(@asn1.sequence([oid_der(oid)]))
    }
    out.push(extension("2.5.29.32", false, @asn1.sequence(body)))
  }
  match self.ski {
    Some(k) => out.push(extension("2.5.29.14", false, @asn1.octet_string(k)))
    None => ()
  }
  match self.aki {
    Some(k) =>
      out.push(
        extension("2.5.29.35", false, @asn1.sequence([@asn1.tlv(0x80, k)])),
      )
    None => ()
  }
  if out.length() == 0 {
    raise @asn1.Malformed("an empty Extensions is not encodable")
  }
  @asn1.sequence(out)
}

///|
fn extension(oid : String, critical : Bool, value : Bytes) -> Bytes {
  let parts : Array[Bytes] = [oid_der(oid) catch { _ => @asn1.null() }]
  if critical {
    parts.push(@asn1.tlv(0x01, b"\xff"))
  }
  parts.push(@asn1.octet_string(value))
  @asn1.sequence(parts)
}

///|
pub extend Exts with Debug::{to_repr}

///|
pub extend Exts with Eq::{not_equal, equal}
