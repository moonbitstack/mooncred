// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn ip_literal(s : String) -> Bytes? {
  let (inner, bracketed) = match s.strip_prefix("[") {
    Some(rest) =>
      match rest.strip_suffix("]") {
        Some(trimmed) => (trimmed.to_owned(), true)
        None => return None
      }
    None =>
      if s.contains("[") || s.contains("]") {
        return None
      } else {
        (s, false)
      }
  }
  let addr = @moonip.Addr::parse(inner) catch { _ => return None }
  guard addr.zone() is None else { return None }
  if bracketed && !addr.is_v6() {
    return None
  }
  Some(addr.encode())
}
