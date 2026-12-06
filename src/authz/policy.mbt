// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Role-based access control policy with inheritance and deny-overrides.
pub struct RbacPolicy {
  priv grants : Map[String, Array[String]]
  priv denies : Map[String, Array[String]]
  priv inherits : Map[String, Array[String]]
}

///|
fn check_cycle(
  role : String,
  inherits : Map[String, Array[String]],
  state : Map[String, Int32],
) -> Unit raise Refused {
  match state.get(role) {
    Some(1) => raise Refused::Cycle(role~)
    Some(2) => return
    _ => ()
  }
  state[role] = 1
  match inherits.get(role) {
    Some(parents) =>
      for parent in parents {
        check_cycle(parent, inherits, state)
      }
    None => ()
  }
  state[role] = 2
}

///|
/// Constructs an RBAC policy and rejects cyclic role inheritance.
pub fn RbacPolicy::new(
  grants~ : Map[String, Array[String]],
  denies~ : Map[String, Array[String]] = Map([]),
  inherits~ : Map[String, Array[String]] = Map([]),
) -> RbacPolicy raise Refused {
  let state : Map[String, Int32] = Map([])
  for role, _ in inherits {
    check_cycle(role, inherits, state)
  }
  { grants, denies, inherits, }
}

///|
fn expand_roles(
  roles : Array[String],
  inherits : Map[String, Array[String]],
) -> Array[String] {
  let seen : Map[String, Bool] = Map([])
  let out : Array[String] = []
  let stack : Array[String] = []
  for r in roles {
    stack.push(r)
  }
  while !stack.is_empty() {
    let cur = stack.unsafe_pop()
    if seen.contains(cur) {
      continue
    }
    seen[cur] = true
    out.push(cur)
    match inherits.get(cur) {
      Some(parents) =>
        for p in parents {
          if !seen.contains(p) {
            stack.push(p)
          }
        }
      None => ()
    }
  }
  out
}

///|
fn perm_matches(pattern : String, action : String, resource : String) -> Bool {
  if pattern == "*:*" || pattern == "*" {
    return true
  }
  match pattern.split_once(":") {
    Some((pa, pr)) =>
      (pa == "*" || pa == action) && (pr == "*" || pr == resource)
    None => pattern == action
  }
}

///|
/// Evaluates an authorization request against the RBAC policy.
pub fn RbacPolicy::decide(self : RbacPolicy, req : Request) -> Decision {
  let roles = expand_roles(req.principal.roles, self.inherits)
  for role in roles {
    match self.denies.get(role) {
      Some(rules) =>
        for pat in rules {
          if perm_matches(pat, req.action, req.resource) {
            return Deny(reason="denied by role " + role)
          }
        }
      None => ()
    }
  }
  for scope in req.principal.scopes {
    if perm_matches(scope, req.action, req.resource) {
      return Allow
    }
  }
  for role in roles {
    match self.grants.get(role) {
      Some(rules) =>
        for pat in rules {
          if perm_matches(pat, req.action, req.resource) {
            return Allow
          }
        }
      None => ()
    }
  }
  Deny(reason="no matching permission")
}

///|
pub impl Authorizer for RbacPolicy with fn decide(self, req) {
  self.decide(req)
}

///|
/// Effect of an ABAC rule.
#derive(Eq, @debug.Debug)
pub(all) enum Effect {
  Allow
  Deny
}

///|
/// Single attribute-based rule evaluated against a request.
pub(all) struct Rule {
  name : String
  effect : Effect
  predicate : (Request) -> Bool
}

///|
/// Builds an ABAC rule.
pub fn Rule::new(
  name~ : String,
  effect~ : Effect,
  predicate~ : (Request) -> Bool,
) -> Rule {
  { name, effect, predicate, }
}

///|
/// Attribute-based access control policy with deny-overrides and default deny.
pub struct AbacPolicy {
  priv rules : Array[Rule]
}

///|
/// Constructs an ABAC policy from rules.
pub fn AbacPolicy::new(rules : Array[Rule]) -> AbacPolicy {
  { rules, }
}

///|
/// Evaluates an authorization request against the ABAC policy.
pub fn AbacPolicy::decide(self : AbacPolicy, req : Request) -> Decision {
  let mut allowed = false
  for rule in self.rules {
    if (rule.predicate)(req) {
      match rule.effect {
        Deny => return Deny(reason="denied by rule " + rule.name)
        Allow => allowed = true
      }
    }
  }
  if allowed {
    Allow
  } else {
    Deny(reason="no matching rule")
  }
}

///|
pub impl Authorizer for AbacPolicy with fn decide(self, req) {
  self.decide(req)
}

///|
/// Authorizer that allows only when all inner authorizers allow.
pub struct AllOf {
  priv items : Array[&Authorizer]
}

///|
pub fn AllOf::new(items : Array[&Authorizer]) -> AllOf {
  { items, }
}

///|
/// Evaluates all inner authorizers and allows only if every one allows.
pub fn AllOf::decide(self : AllOf, req : Request) -> Decision raise Refused {
  if self.items.is_empty() {
    return Deny(reason="empty policy list")
  }
  for item in self.items {
    match item.decide(req) {
      Allow => ()
      Deny(..) as d => return d
    }
  }
  Allow
}

///|
pub impl Authorizer for AllOf with fn decide(self, req) {
  self.decide(req)
}

///|
/// Authorizer that allows when any inner authorizer allows.
pub struct AnyOf {
  priv items : Array[&Authorizer]
}

///|
pub fn AnyOf::new(items : Array[&Authorizer]) -> AnyOf {
  { items, }
}

///|
/// Evaluates inner authorizers and allows if at least one allows.
pub fn AnyOf::decide(self : AnyOf, req : Request) -> Decision raise Refused {
  let mut last_reason = "empty policy list"
  for item in self.items {
    match item.decide(req) {
      Allow => return Allow
      Deny(reason~) => last_reason = reason
    }
  }
  Deny(reason=last_reason)
}

///|
pub impl Authorizer for AnyOf with fn decide(self, req) {
  self.decide(req)
}

///|
/// Registry of named authorizer builders for configuration-driven DIY extensions.
pub struct Registry {
  priv builders : Map[String, (@json.Json) -> &Authorizer raise Refused]
}

///|
/// Creates an empty authorizer registry.
pub fn Registry::new() -> Registry {
  { builders: Map([]), }
}

///|
/// Registers a builder under a policy kind name.
pub fn Registry::register(
  self : Registry,
  kind : String,
  build : (@json.Json) -> &Authorizer raise Refused,
) -> Unit {
  self.builders[kind] = build
}

///|
/// Instantiates a registered authorizer from its kind and JSON configuration.
pub fn Registry::build(
  self : Registry,
  kind : String,
  config : @json.Json,
) -> &Authorizer raise Refused {
  match self.builders.get(kind) {
    Some(f) => f(config)
    None => raise Refused::Unknown(kind~)
  }
}
