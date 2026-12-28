// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "authz principal bridges and expr policy" {
  let p = @authz.Principal::of_dpop("jkt-123", roles=["admin"], scopes=["read"])
  let expr = @authz.Expr::And(
    @authz.Expr::HasRole("admin"),
    @authz.Expr::EqAttr("cnf.jkt", @authz.Value::Str("jkt-123")),
  )
  let pol = @authz.ExprPolicy::new(expr, max_steps=10)
  let req = @authz.Request::new(principal=p, action="GET", resource="/r")
  assert_eq(@authz.Authorizer::decide(pol, req), @authz.Decision::Allow)
  let tiny = @authz.ExprPolicy::new(expr, max_steps=1)
  assert_true(@authz.Authorizer::decide(tiny, req) is @authz.Decision::Deny(..))
  let w = @authz.Principal::of_webauthn("cred-1", "example.com")
  assert_eq(w.attrs.get("uv"), Some(@authz.Value::Bool(true)))
  let s = @authz.Principal::of_sshcert("leo", principals=["ops"])
  assert_eq(s.roles, ["ops"])
}
