///|
/// Clamp an X.509 certificate chain depth limit to `[1, 32]`.
pub fn clamp_chain_depth(
  depth : Int32,
) -> Int32 where {
  proof_ensure: r => valid_chain_depth(r),
} {
  if depth < 1 {
    1
  } else if depth > 32 {
    32
  } else {
    depth
  }
}

///|
/// Compute the remaining token lifetime from `elapsed` to `ttl`.
pub fn remaining_token_ttl(
  elapsed : Int32,
  ttl : Int32,
) -> Int32 where {
  proof_require: elapsed >= 0 && ttl >= 0 && elapsed <= ttl,
  proof_ensure: r => r >= 0 && elapsed + r == ttl,
} {
  ttl - elapsed
}

///|
/// Verify that a JWT clock skew tolerance lies in `[0, 600]` seconds.
pub fn valid_clock_skew(
  skew : Int32,
) -> Bool where {
  proof_require: skew >= 0 && skew <= 600,
  proof_ensure: r => r,
} {
  skew >= 0 && skew <= 600
}

///|
/// RFC 5280 §6.1: `max_path_length` strictly decreases for each non-self-issued intermediate CA.
pub fn law_path_len_monotone_dec(
  limit : Int32,
) -> Int32 where {
  proof_require: limit > 0 && limit <= 32,
  proof_ensure: r => r >= 0 && r < limit,
} {
  limit - 1
}

///|
/// Explicit Deny always absorbs Allow in the authz decision lattice.
pub fn law_rbac_deny_absorbs_allow(
  allow : Bool,
  deny : Bool,
) -> Bool where {
  proof_ensure: r => deny_wins(allow, deny, r),
} {
  if deny {
    false
  } else {
    allow
  }
}

///|
/// RFC 9901 SD-JWT: decoy digest count is always non-negative after clamping.
pub fn law_sdjwt_decoy_count_nonneg(
  requested : Int32,
) -> Int32 where {
  proof_ensure: r => r >= 0 && r <= 64,
} {
  if requested < 0 {
    0
  } else if requested > 64 {
    64
  } else {
    requested
  }
}

///|
/// RFC 6962 CT SCT: required distinct log operators is clamped to `[1, 16]`.
pub fn law_ct_min_logs_bounded(
  item : Int32,
  stop : Int32,
) -> Int32 where {
  proof_require: stop >= 1 && stop <= 16,
  proof_ensure: r => r >= 1 && r <= stop,
} {
  if item < 1 {
    1
  } else if item > stop {
    stop
  } else {
    item
  }
}
