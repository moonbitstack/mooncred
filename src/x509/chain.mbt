// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
priv struct Search {
  certs : Array[Cert]
  roots : Roots
  now : Int64
  policy : Policy
  mut spent : Int32
  mut compared : Int32
  mut first : Refused?
  path : Array[(Cert, Int32)]
}

///|
fn Search::note(self : Search, e : Refused) -> Unit {
  if self.first is None {
    self.first = Some(e)
  }
}

///|
fn Search::signed(
  self : Search,
  child : Cert,
  at : Int32,
  issuer : Spki,
) -> Bool raise Refused {
  self.spent = self.spent + 1
  if self.spent > self.policy.budget {
    raise Budget(limit=self.policy.budget)
  }
  if rsa_bits(issuer) is Some(n) && n < self.policy.bits {
    self.note(Weak(at~))
    return false
  }
  if !self.policy.dsa && is_dsa(issuer) {
    self.note(Algorithm(at~, oid=child.alg))
    return false
  }
  let ok = child.signed_by(issuer) catch {
    @asn1.Unsupported(_) => {
      self.note(Algorithm(at~, oid=child.alg))
      return false
    }
    @asn1.Malformed(m) => {
      self.note(Malformed(at~, m))
      return false
    }
  }
  if !ok {
    self.note(Signature(at~))
  }
  ok
}

///|
fn is_dsa(spki : Spki) -> Bool {
  (spki.key() catch { _ => return false }) is Dsa(_)
}

///|
fn rsa_bits(spki : Spki) -> Int32? {
  guard (spki.key() catch { _ => return None }) is Rsa(k) else { return None }
  let n = k.modulus()
  guard n.length() > 0 else { return Some(0) }
  let top = n[0].to_int()
  let mut lead = 0
  while lead < 8 && (top & (0x80 >> lead)) == 0 {
    lead = lead + 1
  }
  Some(n.length() * 8 - lead)
}

///|
fn Search::grow(self : Search) -> Array[Cert]? raise Refused {
  let (child, child_at) = self.path[self.path.length() - 1]
  for anchor in self.roots.named(child.issuer.raw) {
    if self.signed(child, child_at, anchor.spki) {
      match self.constrained(anchor) {
        Some(e) => self.note(e)
        None => {
          let out = self.path.map(p => p.0)
          out.push(anchor)
          return Some(out)
        }
      }
    }
  }
  let below = self.intermediates()
  for at in self.candidates(child) {
    let cand = self.certs[at]
    if below + (if self_issued(cand) { 0 } else { 1 }) > self.policy.depth {
      self.note(Depth(limit=self.policy.depth))
      continue
    }
    let ok = self.issuer_ok(cand, at, below) catch {
      e => {
        self.note(e)
        false
      }
    }
    if ok && self.signed(child, child_at, cand.spki) {
      self.path.push((cand, at))
      if self.grow() is Some(p) {
        return Some(p)
      }
      self.path.pop() |> ignore
    }
  }
  None
}

///|
fn Search::intermediates(self : Search) -> Int32 {
  let mut count = 0
  for i in 1..<self.path.length() {
    if !self_issued(self.path[i].0) {
      count = count + 1
    }
  }
  count
}

///|
fn Roots::anchored(self : Roots, cert : Cert) -> Bool {
  self.named(cert.subject.raw).iter().any(a => a.raw == cert.raw)
}

///|
fn self_issued(c : Cert) -> Bool {
  c.subject.raw == c.issuer.raw
}

///|
fn Search::candidates(self : Search, child : Cert) -> Array[Int32] {
  let likely = []
  let rest = []
  for at in 1..<self.certs.length() {
    let c = self.certs[at]
    if c.subject.raw != child.issuer.raw {
      continue
    }
    if self.path.iter().any(p => p.0.raw == c.raw) {
      continue
    }
    if child.exts.aki is Some(k) && c.exts.ski == Some(k) {
      likely.push(at)
    } else {
      rest.push(at)
    }
  }
  likely + rest
}

///|
fn Search::issuer_ok(
  self : Search,
  cand : Cert,
  at : Int32,
  below : Int32,
) -> Bool raise Refused {
  check_common(cand, at, self.now)
  if !cand.exts.ca {
    raise Authority(at~)
  }
  if cand.exts.key_usage is Some(ku) && !ku.get(5) {
    raise Authority(at~)
  }
  if cand.exts.path_len is Some(n) && below > n {
    raise Authority(at~)
  }
  if !key_usage_fits(cand.spki, cand.exts.key_usage) {
    raise KeyUsage(at~)
  }
  if !allows(cand.exts.eku, self.policy.usage) {
    raise Purpose(at~)
  }
  true
}

///|
fn Search::constrained(self : Search, anchor : Cert) -> Refused? raise Refused {
  let path = self.path
  let tops : Array[(Cert, Int32)] = [(anchor, path.length())]
  for k in 1..<path.length() {
    tops.push((path[k].0, k))
  }
  for top in tops {
    let (ca, k) = top
    guard ca.exts.constraints is Some(nc) else { continue }
    for i in 0..<k {
      let (c, at) = path[i]
      if i > 0 && self_issued(c) {
        continue
      }
      if self.outside(c, nc) is Some(name) {
        return Some(Constraint(at~, name~))
      }
    }
  }
  None
}

///|
fn names_of(c : Cert) -> Array[GeneralName] {
  let out = c.exts.san.copy()
  if c.subject.rdns.length() > 0 {
    out.push(Dir(c.subject))
  }
  out
}

///|
fn kind_of(g : GeneralName) -> Int32 {
  match g {
    Email(_) => 1
    Dns(_) => 2
    Dir(_) => 4
    Uri(_) => 6
    Ip(_) => 7
    Named(n, _) => n
  }
}

///|
priv enum Subtrees {
  Permitted
  Excluded
}

///|
fn Search::outside(
  self : Search,
  c : Cert,
  nc : Constraints,
) -> String? raise Refused {
  for name in names_of(c) {
    let kind = kind_of(name)
    let permitted = nc.permitted.filter(g => kind_of(g) == kind)
    let excluded = nc.excluded.filter(g => kind_of(g) == kind)
    let mut bad = false
    if permitted.length() > 0 {
      bad = true
      for p in permitted {
        match self.within(name, p, Permitted) {
          Some(true) => bad = false
          Some(false) => ()
          None => return Some(show_name(name))
        }
      }
    }
    for x in excluded {
      match self.within(name, x, Excluded) {
        Some(true) | None => bad = true
        Some(false) => ()
      }
    }
    if bad {
      return Some(show_name(name))
    }
  }
  None
}

///|
fn show_name(g : GeneralName) -> String {
  match g {
    Dns(s) | Email(s) | Uri(s) => s
    Ip(a) => @base16.encode(a[:])
    Dir(n) => @base16.encode(n.raw[:])
    Named(k, v) => k.to_string() + ":" + @base16.encode(v[:])
  }
}

///|
fn Search::within(
  self : Search,
  name : GeneralName,
  base : GeneralName,
  role : Subtrees,
) -> Bool? raise Refused {
  self.compared = self.compared + 1
  if self.compared > self.policy.comparisons {
    raise Comparisons(limit=self.policy.comparisons)
  }
  match (name, base) {
    (Dns(n), Dns(b)) => dns_within(n, b, role)
    (Email(n), Email(b)) => Some(email_within(n, b))
    (Uri(n), Uri(b)) =>
      match uri_host(n) {
        Some(h) if ip_literal(h) is None => Some(host_within(h, b))
        _ => None
      }
    (Ip(n), Ip(b)) => Some(ip_within(n, b))
    (Dir(n), Dir(b)) => Some(dir_within(n, b))
    _ => None
  }
}
