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
