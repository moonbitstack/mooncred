// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Unified Principal constructors for modern credentials and step-bounded ExprPolicy.

///|
/// Construct a `Principal` from a verified DPoP thumbprint and optional scopes/roles.
pub fn Principal::of_dpop(
  jkt : String,
  roles~ : Array[String] = [],
  scopes~ : Array[String] = [],
  attrs~ : Map[String, Value] = Map([]),
) -> Principal {
  let out = attrs.copy()
  out["cnf.jkt"] = Value::Str(jkt)
  { subject: jkt, roles, scopes, attrs: out, }
}

///|
/// Construct a `Principal` from a verified SD-JWT claim map.
pub fn Principal::of_sdjwt(claims : Map[String, Json]) -> Principal {
  Principal::of_claims(claims)
}

///|
/// Construct a `Principal` from a verified PASETO v4 claim map.
pub fn Principal::of_paseto(claims : Map[String, Json]) -> Principal {
  Principal::of_claims(claims)
}

///|
/// Construct a `Principal` from a verified WebAuthn credential ID and RP ID.
pub fn Principal::of_webauthn(
  credential_id : String,
  rp_id : String,
  user_verified~ : Bool = true,
  roles~ : Array[String] = [],
  scopes~ : Array[String] = [],
) -> Principal {
  let attrs : Map[String, Value] = Map([])
  attrs["rp_id"] = Value::Str(rp_id)
  attrs["uv"] = Value::Bool(user_verified)
  { subject: credential_id, roles, scopes, attrs, }
}

///|
/// Construct a `Principal` from a verified OpenSSH certificate key ID and principals.
pub fn Principal::of_sshcert(
  key_id : String,
  principals~ : Array[String] = [],
  scopes~ : Array[String] = [],
) -> Principal {
  let attrs : Map[String, Value] = Map([])
  attrs["key_id"] = Value::Str(key_id)
  { subject: key_id, roles: principals, scopes, attrs, }
}

///|
/// Deterministic attribute condition expression with step quota.
pub(all) enum Expr {
  EqAttr(String, Value)
  HasRole(String)
  HasScope(String)
  And(Expr, Expr)
  Or(Expr, Expr)
  Not(Expr)
}

///|
/// Step-bounded ABAC expression policy implementing `Authorizer`.
pub(all) struct ExprPolicy {
  expr : Expr
  max_steps : Int32
}

///|
pub fn ExprPolicy::new(expr : Expr, max_steps~ : Int32 = 64) -> ExprPolicy {
  { expr, max_steps, }
}

///|
fn eval_expr(
  expr : Expr,
  p : Principal,
  steps : Ref[Int32],
  max_steps : Int32,
) -> Bool raise Refused {
  steps.val += 1
  if steps.val > max_steps {
    raise Malformed(at="expr", reason="ExprPolicy exceeded max_steps budget")
  }
  match expr {
    EqAttr(k, want) => p.attrs.get(k) == Some(want)
    HasRole(r) => p.roles.contains(r)
    HasScope(s) => p.scopes.contains(s)
    And(a, b) =>
      eval_expr(a, p, steps, max_steps) && eval_expr(b, p, steps, max_steps)
    Or(a, b) =>
      eval_expr(a, p, steps, max_steps) || eval_expr(b, p, steps, max_steps)
    Not(a) => !eval_expr(a, p, steps, max_steps)
  }
}

///|
pub impl Authorizer for ExprPolicy with fn decide(self, req) {
  let steps : Ref[Int32] = { val: 0, }
  let ok = eval_expr(self.expr, req.principal, steps, self.max_steps) catch {
    _ => return Decision::Deny(reason="expr step budget exceeded")
  }
  if ok {
    Decision::Allow
  } else {
    Decision::Deny(reason="expr predicate returned false")
  }
}
