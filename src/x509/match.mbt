// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn dns_within(name : String, base : String, role : Subtrees) -> Bool? {
  if !dns_id(name, wildcard=true, constraint=false) ||
    !dns_id(base, wildcard=false, constraint=true) {
    return None
  }
  let n = name.to_lower()
  let b = base.to_lower()
  if b.length() == 0 {
    return Some(true)
  }
  let under = if b.has_prefix(".") {
    n.has_suffix(b)
  } else {
    n == b || n.has_suffix("." + b)
  }
  if under {
    return Some(true)
  }
  if role is Excluded && n.strip_prefix("*") is Some(rest) {
    guard b.split_once(".") is Some((label, parent)) && label.length() > 0 else {
      return Some(false)
    }
    return Some("." + parent.to_owned() == rest.to_owned())
  }
  Some(false)
}

///|
fn host_within(host : String, base : String) -> Bool {
  let h = host.to_lower()
  let b = base.to_lower()
  if b.has_prefix(".") {
    h.has_suffix(b)
  } else {
    h == b
  }
}

///|
fn email_within(name : String, base : String) -> Bool {
  guard name.split_once("@") is Some((_, host)) else { return false }
  let h = host.to_owned().to_lower()
  if base.contains("@") {
    return name.to_lower() == base.to_lower()
  }
  let b = base.to_lower()
  if b.has_prefix(".") {
    h.has_suffix(b)
  } else {
    h == b
  }
}

///|
fn ip_within(addr : Bytes, base : Bytes) -> Bool {
  let n = addr.length()
  if base.length() != 2 * n {
    return false
  }
  for i in 0..<n {
    let mask = base[n + i]
    if (addr[i] & mask) != (base[i] & mask) {
      return false
    }
  }
  true
}

///|
fn dir_within(name : Name, base : Name) -> Bool {
  let (ns, bs) = (rdn_raws(name), rdn_raws(base)) catch { _ => return false }
  if bs.length() > ns.length() {
    return false
  }
  for i, b in bs {
    if ns[i] != b {
      return false
    }
  }
  true
}

///|
fn before(s : String, sep : String) -> String {
  match s.split_once(sep) {
    Some((a, _)) => a.to_owned()
    None => s
  }
}

///|
fn uri_host(uri : String) -> String? {
  guard uri.split_once("://") is Some((_, rest)) else { return None }
  let authority = before(before(before(rest.to_owned(), "/"), "?"), "#")
  let host = match authority.rev_find("@") {
    Some(i) => authority[i + 1:].to_owned()
    None => authority
  }
  let h = if host.has_prefix("[") {
    before(host, "]") + "]"
  } else {
    before(host, ":")
  }
  if h.length() == 0 {
    None
  } else {
    Some(h)
  }
}
