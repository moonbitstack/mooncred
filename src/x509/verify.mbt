// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Certification path validation (RFC 5280 §6).

///|
/// Why a chain was refused.
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(at~ : Int32, String)
  Expired(at~ : Int32)
  Premature(at~ : Int32)
  Issuer
  Authority(at~ : Int32)
  Signature(at~ : Int32)
  Depth(limit~ : Int32)
  Budget(limit~ : Int32)
  Host(String)
  Purpose(at~ : Int32)
  Critical(at~ : Int32, oid~ : String)
  Constraint(at~ : Int32, name~ : String)
  Algorithm(at~ : Int32, oid~ : String)
  Weak(at~ : Int32)
  KeyUsage(at~ : Int32)
  Comparisons(limit~ : Int32)
  Revoked(at~ : Int32)
}

///|
/// The key purpose the leaf must allow (RFC 5280 §4.2.1.12).
#derive(Eq, Debug)
pub(all) enum Usage {
  Server
  Client
  Any
  Other(String)
}

///|
fn Usage::oid(self : Usage) -> String? {
  match self {
    Server => Some(eku_server_auth)
    Client => Some(eku_client_auth)
    Any => None
    Other(o) => Some(o)
  }
}

///|
/// What a validation asks for and how far it may go.
#derive(Eq, Debug)
pub(all) struct Policy {
  usage : Usage
  depth : Int32
  budget : Int32
  comparisons : Int32
  bits : Int32
  anchor_leaf : Bool
  dsa : Bool
}

///|
/// Preset policy for server certificates (webpki defaults).
pub let policy : Policy = {
  usage: Server,
  depth: 6,
  budget: 100,
  comparisons: 250_000,
  bits: 2048,
  anchor_leaf: false,
  dsa: false,
}

///|
/// A policy with any field changed from the preset.
pub fn Policy::new(
  usage~ : Usage = policy.usage,
  depth~ : Int32 = policy.depth,
  budget~ : Int32 = policy.budget,
  comparisons~ : Int32 = policy.comparisons,
  bits~ : Int32 = policy.bits,
  anchor_leaf~ : Bool = policy.anchor_leaf,
  dsa~ : Bool = policy.dsa,
) -> Policy {
  { usage, depth, budget, comparisons, bits, anchor_leaf, dsa, }
}

///|
/// Three-layer policy merge powered by `@moonknob.Merge`.
pub fn Policy::merge(
  base : Policy,
  usage? : Usage,
  depth? : Int32,
  budget? : Int32,
  comparisons? : Int32,
  bits? : Int32,
  anchor_leaf? : Bool,
  dsa? : Bool,
  wins~ : @moonknob.Wins = @moonknob.Extra,
  clash~ : @moonknob.OnClash[Policy] = @moonknob.Ignore,
) -> Policy {
  let m = @moonknob.Merge::new(wins)
  let merged : Policy = {
    usage: m.pick("usage", base.usage, usage),
    depth: m.pick("depth", base.depth, depth),
    budget: m.pick("budget", base.budget, budget),
    comparisons: m.pick("comparisons", base.comparisons, comparisons),
    bits: m.pick("bits", base.bits, bits),
    anchor_leaf: m.pick("anchor_leaf", base.anchor_leaf, anchor_leaf),
    dsa: m.pick("dsa", base.dsa, dsa),
  }
  m.settle(clash, base, merged, "x509.Policy")
}

///|
/// Trust anchors.
struct Roots {
  certs : Array[Cert]
  by_subject : Map[Bytes, Array[Int32]]
}

///|
/// Anchors from DER certificates.
pub fn Roots::new(certs? : ArrayView[Bytes]) -> Roots raise @asn1.Refused {
  let roots : Roots = { certs: [], by_subject: Map([]), }
  if certs is Some(list) {
    for der in list {
      roots.add(der[:])
    }
  }
  roots
}

///|
/// Anchors from a PEM bundle.
pub fn Roots::pem(bundle : String) -> Roots raise @asn1.Refused {
  Roots::new(certs=pems(bundle)[:])
}

///|
/// Add one anchor.
pub fn Roots::add(self : Roots, der : BytesView) -> Unit raise @asn1.Refused {
  let cert = parse(der.to_owned()[:])
  let key = cert.subject.raw
  let slot = self.by_subject.get(key).unwrap_or([])
  for i in slot {
    if self.certs[i].raw == cert.raw {
      return
    }
  }
  slot.push(self.certs.length())
  self.by_subject[key] = slot
  self.certs.push(cert)
}

///|
/// How many anchors there are.
pub fn Roots::length(self : Roots) -> Int32 {
  self.certs.length()
}

///|
/// The anchors, in the order they were added.
pub fn Roots::iter(self : Roots) -> Iter[Cert] {
  self.certs.iter()
}

///|
fn Roots::named(self : Roots, name : Bytes) -> Array[Cert] {
  match self.by_subject.get(name) {
    Some(ids) => ids.map(i => self.certs[i])
    None => []
  }
}

///|
/// Validate a chain and return the path found. When `revoked` is supplied (e.g. from stapled
/// OCSP or CRL checks), any revoked leaf/intermediate raises `Refused::Revoked(at~)`.
pub fn verify(
  chain : ArrayView[Bytes],
  roots : Roots,
  now~ : Int64,
  host? : String,
  policy~ : Policy = policy,
  revoked? : (Cert, Cert) -> Bool,
) -> Array[Cert] raise Refused {
  if chain.length() == 0 {
    raise Malformed(at=0, "empty chain")
  }
  let certs : Array[Cert] = []
  for i, der in chain {
    certs.push(
      parse(der[:]) catch {
        @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(at=i, m)
      },
    )
  }
  let leaf = certs[0]
  check_common(leaf, 0, now)
  if leaf.exts.ca && !(policy.anchor_leaf && roots.anchored(leaf)) {
    raise Authority(at=0)
  }
  if !key_usage_fits(leaf.spki, leaf.exts.key_usage) {
    raise KeyUsage(at=0)
  }
  if !allows(leaf.exts.eku, policy.usage) {
    raise Purpose(at=0)
  }
  if host is Some(h) && !leaf.matches(h) {
    raise Host(h)
  }
  let search : Search = {
    certs,
    roots,
    now,
    policy,
    spent: 0,
    compared: 0,
    first: None,
    path: [(leaf, 0)],
  }
  let found = match search.grow() {
    Some(path) => path
    None =>
      match search.first {
        Some(e) => raise e
        None => raise Issuer
      }
  }
  if revoked is Some(is_revoked) {
    for i in 0..<(found.length() - 1) {
      if is_revoked(found[i], found[i + 1]) {
        raise Revoked(at=i)
      }
    }
  }
  found
}

///|
fn check_common(c : Cert, at : Int32, now : Int64) -> Unit raise Refused {
  if c.exts.unknown_critical.get(0) is Some(oid) {
    raise Critical(at~, oid~)
  }
  if now < c.validity.not_before {
    raise Premature(at~)
  }
  if now > c.validity.not_after {
    raise Expired(at~)
  }
}

///|
fn allows(eku : Array[String]?, usage : Usage) -> Bool {
  match (eku, usage.oid()) {
    (None, _) | (_, None) => true
    (Some(list), Some(oid)) => list.contains(oid) || list.contains(eku_any)
  }
}

///|
fn key_usage_fits(spki : Spki, ku : @asn1.Bits?) -> Bool {
  guard ku is Some(bits) else { return true }
  let key = spki.key() catch { _ => return true }
  guard key is MlDsa(_) else { return true }
  !(bits.get(2) || bits.get(3) || bits.get(4) || bits.get(7) || bits.get(8))
}

///|
pub impl Show for Refused with fn output(self, logger) {
  let text = match self {
    Malformed(at~, m) => "certificate \{at} is malformed: " + m
    Expired(at~) => "certificate \{at} has expired"
    Premature(at~) => "certificate \{at} is not yet valid"
    Issuer => "no issuer among the intermediates or the anchors"
    Authority(at~) => "certificate \{at} acts outside its authority"
    Signature(at~) => "the signature on certificate \{at} does not verify"
    Depth(limit~) => "more than \{limit} intermediates"
    Budget(limit~) => "more than \{limit} signature checks"
    Host(h) => "the certificate does not name " + h
    Purpose(at~) => "certificate \{at} does not allow the purpose asked for"
    Critical(at~, oid~) =>
      "certificate \{at} has an unknown critical extension " + oid
    Constraint(at~, name~) =>
      "certificate \{at} names " + name + " outside a name constraint"
    Algorithm(at~, oid~) =>
      "certificate \{at} is signed with an unsupported algorithm " + oid
    Weak(at~) =>
      "certificate \{at} is signed with an RSA key below the policy's bits"
    KeyUsage(at~) => "certificate \{at} asserts a key usage its key cannot have"
    Comparisons(limit~) => "more than \{limit} name-constraint comparisons"
    Revoked(at~) => "certificate \{at} is revoked"
  }
  logger.write_string(text)
}

///|
pub extend Refused with Show::{to_string, output}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Usage with Eq::{equal, not_equal}

///|
pub extend Usage with Debug::{to_repr}

///|
pub extend Policy with Eq::{equal, not_equal}

///|
pub extend Policy with Debug::{to_repr}
