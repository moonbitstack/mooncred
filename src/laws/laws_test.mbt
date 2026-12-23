///|
test "mooncred formal laws" {
  assert_eq(@laws.clamp_chain_depth(0), 1)
  assert_eq(@laws.clamp_chain_depth(64), 32)
  assert_eq(@laws.clamp_chain_depth(5), 5)
  assert_eq(@laws.remaining_token_ttl(30, 300), 270)
  assert_true(@laws.valid_clock_skew(60))
}
