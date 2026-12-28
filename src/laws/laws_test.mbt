///|
test "formal laws smoke" {
  assert_eq(@laws.clamp_chain_depth(0), 1)
  assert_eq(@laws.clamp_chain_depth(100), 32)
  assert_eq(@laws.remaining_token_ttl(10, 60), 50)
  assert_true(@laws.valid_clock_skew(30))
  assert_eq(@laws.law_path_len_monotone_dec(5), 4)
  assert_false(@laws.law_rbac_deny_absorbs_allow(true, true))
  assert_true(@laws.law_rbac_deny_absorbs_allow(true, false))
  assert_eq(@laws.law_sdjwt_decoy_count_nonneg(-5), 0)
  assert_eq(@laws.law_ct_min_logs_bounded(20, 10), 10)
}
