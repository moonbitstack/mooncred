// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
struct DiyAuthorizer {
  owner_only : Bool
}

///|
impl @authz.Authorizer for DiyAuthorizer with fn decide(self, req) {
  if self.owner_only && req.principal.subject == req.resource {
    @authz.Decision::Allow
  } else {
    @authz.Decision::Deny(reason="not owner")
  }
}

///|
test "rbac inheritance, wildcards, scopes, and deny-wins" {
  let grants : Map[String, Array[String]] = Map([])
  grants["reader"] = ["read:*"]
  grants["admin"] = ["*:*"]
  let denies : Map[String, Array[String]] = Map([])
  denies["restricted"] = ["write:secret"]
  let inherits : Map[String, Array[String]] = Map([])
  inherits["editor"] = ["reader"]
  let policy = @authz.RbacPolicy::new(grants~, denies~, inherits~)
  let editor = @authz.Principal::new(subject="alice", roles=["editor"])
  assert_true(
    policy
    .decide(
      @authz.Request::new(principal=editor, action="read", resource="doc"),
    )
    .is_allowed(),
  )
  assert_false(
    policy
    .decide(
      @authz.Request::new(principal=editor, action="write", resource="doc"),
    )
    .is_allowed(),
  )
  let scoped = @authz.Principal::new(
    subject="bob",
    roles=["admin", "restricted"],
    scopes=["write:secret"],
  )
  assert_false(
    policy
    .decide(
      @authz.Request::new(principal=scoped, action="write", resource="secret"),
    )
    .is_allowed(),
  )
  assert_true(
    policy
    .decide(
      @authz.Request::new(principal=scoped, action="write", resource="public"),
    )
    .is_allowed(),
  )
}

///|
test "rbac rejects cyclic inheritance" {
  let inherits : Map[String, Array[String]] = Map([])
  inherits["a"] = ["b"]
  inherits["b"] = ["a"]
  let raised = try {
    ignore(@authz.RbacPolicy::new(grants=Map([]), inherits~))
    false
  } catch {
    @authz.Refused::Cycle(..) => true
    _ => false
  }
  assert_true(raised)
}

///|
test "abac, combinators, and diy registry" {
  let abac = @authz.AbacPolicy::new([
    @authz.Rule::new(name="dept", effect=Allow, predicate=fn(req) {
      req.principal.attrs.get("dept") == Some(@authz.Value::Str("eng"))
    }),
    @authz.Rule::new(name="frozen", effect=Deny, predicate=fn(req) {
      req.context.get("frozen") == Some(@authz.Value::Bool(true))
    }),
  ])
  let eng = @authz.Principal::new(
    subject="alice",
    attrs=Map([("dept", @authz.Value::Str("eng"))]),
  )
  assert_true(
    abac
    .decide(@authz.Request::new(principal=eng, action="deploy", resource="svc"))
    .is_allowed(),
  )
  assert_false(
    abac
    .decide(
      @authz.Request::new(
        principal=eng,
        action="deploy",
        resource="svc",
        context=Map([("frozen", @authz.Value::Bool(true))]),
      ),
    )
    .is_allowed(),
  )
  let reg = @authz.Registry::new()
  reg.register("diy", fn(_cfg) { ({ owner_only: true, } : DiyAuthorizer) })
  let custom = reg.build("diy", @json.Json::null())
  let combined = @authz.AllOf::new([abac, custom])
  assert_true(
    combined
    .decide(@authz.Request::new(principal=eng, action="edit", resource="alice"))
    .is_allowed(),
  )
  assert_false(
    combined
    .decide(@authz.Request::new(principal=eng, action="edit", resource="bob"))
    .is_allowed(),
  )
}

///|
test "principal projection from jwt claims and x509 cert" {
  let claims : Map[String, @json.Json] = Map([])
  claims["sub"] = @json.Json::string("u1")
  claims["roles"] = @json.Json::array([@json.Json::string("ops")])
  claims["scope"] = @json.Json::string("read:metrics write:alerts")
  let p = @authz.Principal::of_claims(claims)
  assert_eq(p.subject, "u1")
  assert_eq(p.roles, ["ops"])
  assert_eq(p.scopes, ["read:metrics", "write:alerts"])

  let seed = b"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x20"
  let key = @x509.PrivateKey::Ec(
    @ecdsa.PrivateKey::new(seed[:], curve=@curve.P256),
  )
  let der = @x509.self_signed(
    key~,
    cn="svc.internal",
    serial=b"\x01",
    not_before=100L,
    not_after=200L,
  )
  let cert = @x509.parse(der[:])
  let cp = @authz.Principal::of_cert(cert)
  assert_eq(cp.subject, "svc.internal")
}
