// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// COSE_Sign1, COSE_Sign (tag 98), COSE_Key and RFC 9679 thumbprint (RFC 9052 / 9053).

///|
#derive(Eq, Debug)
pub(all) suberror Refused {
  Malformed(String)
  Unsupported(String)
  Signature
  Key
  Expired(at~ : Int64)
  TooEarly(at~ : Int64)
}

///|
#derive(Eq, Debug)
pub(all) enum Alg {
  ES256
  EdDSA
  RS256
  HS256
  A128GCM
  A192GCM
  A256GCM
  MLDSA44
  MLDSA65
  MLDSA87
}

///|
fn Alg::id(self : Alg) -> Int64 {
  match self {
    ES256 => -7L
    EdDSA => -8L
    RS256 => -257L
    HS256 => 5L
    A128GCM => 1L
    A192GCM => 2L
    A256GCM => 3L
    MLDSA44 => -48L
    MLDSA65 => -49L
    MLDSA87 => -50L
  }
}

///|
fn Alg::of_id(number : Int64) -> Alg raise Refused {
  match number {
    -7L => ES256
    -8L => EdDSA
    -257L => RS256
    5L => HS256
    1L => A128GCM
    2L => A192GCM
    3L => A256GCM
    -48L => MLDSA44
    -49L => MLDSA65
    -50L => MLDSA87
    _ => raise Unsupported("algorithm identifier \{number}")
  }
}

///|
fn Alg::key_size(self : Alg) -> Int32 raise Refused {
  match self {
    A128GCM => 16
    A192GCM => 24
    A256GCM => 32
    _ => raise Malformed("this identifier is not an encryption algorithm")
  }
}

///|
pub fn Alg::name(self : Alg) -> String {
  match self {
    ES256 => "ES256"
    EdDSA => "EdDSA"
    RS256 => "RS256"
    HS256 => "HS256"
    A128GCM => "A128GCM"
    A192GCM => "A192GCM"
    A256GCM => "A256GCM"
    MLDSA44 => "ML-DSA-44"
    MLDSA65 => "ML-DSA-65"
    MLDSA87 => "ML-DSA-87"
  }
}

///|
fn header(alg : Alg, kid : BytesView?, iv : BytesView?) -> Bytes {
  let pairs : Array[(@cbor.Value, @cbor.Value)] = [(Int(1), Int(alg.id()))]
  if kid is Some(k) {
    pairs.push((Int(4), Bytes(k.to_owned())))
  }
  if iv is Some(v) {
    pairs.push((Int(5), Bytes(v.to_owned())))
  }
  @cbor.encode(Map(pairs))
}

///|
fn header_alg(head : Bytes, want : Alg) -> Alg raise Refused {
  let value = @cbor.decode(head[:]) catch {
    Malformed(m) => raise Malformed("the head header: " + m)
    Unsupported(m) => raise Unsupported("the head header: " + m)
  }
  let named = match value.get(Int(1)) {
    Some(held) =>
      match held.int() {
        Some(number) => Alg::of_id(number)
        None => raise Malformed("the head header's algorithm is not an integer")
      }
    None => raise Malformed("the head header names no algorithm")
  }
  if named != want {
    raise Malformed("the message is " + named.name() + ", not " + want.name())
  }
  named
}

///|
fn signature_structure(
  head : Bytes,
  external : BytesView,
  payload : BytesView,
) -> Bytes {
  @cbor.encode(
    Array([
      Text("Signature1"),
      Bytes(head),
      Bytes(external.to_owned()),
      Bytes(payload.to_owned()),
    ]),
  )
}

///|
pub fn sign1(
  payload : BytesView,
  alg~ : Alg,
  signer : &@spec.Signer,
  kid? : BytesView,
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  match alg {
    A128GCM | A192GCM | A256GCM =>
      raise Malformed("a signature is not made with " + alg.name())
    _ => ()
  }
  let head = header(alg, kid, None)
  let signature = signer.sign(signature_structure(head, external, payload)[:])
  @cbor.encode(
    Tag(
      18UL,
      Array([Bytes(head), Map([]), Bytes(payload.to_owned()), Bytes(signature)]),
    ),
  )
}

///|
#derive(Eq, Debug)
pub(all) struct Message {
  head : Bytes
  payload : Bytes
  tail : Bytes
}

///|
pub fn parse(octets : BytesView, tag~ : UInt64) -> Message raise Refused {
  let value = @cbor.decode(octets) catch {
    Malformed(m) => raise Malformed(m)
    Unsupported(m) => raise Unsupported(m)
  }
  let body = match value {
    Tag(number, inner) => {
      if number != tag {
        raise Malformed("a tag of \{number}, not \{tag}")
      }
      inner
    }
    _ => value
  }
  let encrypted = tag == 16UL
  let count = if encrypted { 3 } else { 4 }
  guard body is Array(items) && items.length() == count else {
    raise Malformed("a single-recipient structure is \{count} items")
  }
  let head = bytes_at(body, 0)
  let payload = if encrypted { b"" } else { bytes_at(body, 2) }
  let tail = bytes_at(body, count - 1)
  { head, payload, tail, }
}

///|
fn bytes_at(body : @cbor.Value, at : Int32) -> Bytes raise Refused {
  guard body is Array(items) else { raise Malformed("not an array") }
  if at >= items.length() {
    raise Malformed("an item at \{at}, where the array has \{items.length()}")
  }
  guard items[at] is Bytes(octets) else {
    raise Malformed("item \{at} is not a byte string")
  }
  octets
}

///|
pub fn verify1(
  octets : BytesView,
  alg~ : Alg,
  verifier : &@spec.Verifier,
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  let message = parse(octets, tag=18UL)
  header_alg(message.head, alg) |> ignore
  let structure = signature_structure(message.head, external, message.payload)
  if !verifier.verify(structure[:], message.tail[:]) {
    raise Signature
  }
  message.payload
}

///|
/// A single signature entry inside a multi-signature `COSE_Sign` (tag 98).
pub(all) struct CoSignature {
  head : Bytes
  sig : Bytes
}

///|
/// Build a multi-signature `COSE_Sign` (RFC 9052 §4.1, tag 98).
pub fn sign_multi(
  payload : BytesView,
  signers : Array[(Alg, &@spec.Signer, BytesView?)],
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  let sigs : Array[@cbor.Value] = []
  for entry in signers {
    let (alg, signer, kid) = entry
    match alg {
      A128GCM | A192GCM | A256GCM =>
        raise Malformed("a signature is not made with " + alg.name())
      _ => ()
    }
    let sig_head = header(alg, kid, None)
    let to_sign = @cbor.encode(
      Array([
        Text("Signature"),
        Bytes(b""),
        Bytes(sig_head),
        Bytes(external.to_owned()),
        Bytes(payload.to_owned()),
      ]),
    )
    let s = signer.sign(to_sign[:])
    sigs.push(Array([Bytes(sig_head), Map([]), Bytes(s)]))
  }
  @cbor.encode(
    Tag(
      98UL,
      Array([Bytes(b""), Map([]), Bytes(payload.to_owned()), Array(sigs)]),
    ),
  )
}

///|
/// Verify a `COSE_Sign` (tag 98) message; returns payload if at least one signer matches.
pub fn verify_multi(
  octets : BytesView,
  alg~ : Alg,
  verifier : &@spec.Verifier,
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  let value = @cbor.decode(octets) catch {
    Malformed(m) => raise Malformed(m)
    Unsupported(m) => raise Unsupported(m)
  }
  let body = match value {
    Tag(98UL, inner) => inner
    Tag(n, _) => raise Malformed("expected COSE_Sign tag 98, got \{n}")
    other => other
  }
  guard body is Array([Bytes(body_head), _, Bytes(payload), Array(sigs)]) else {
    raise Malformed("COSE_Sign must be a 4-element array")
  }
  for s in sigs {
    guard s is Array([Bytes(sig_head), _, Bytes(sig)]) else { continue }
    let ok_alg = header_alg(sig_head, alg) catch { _ => continue }
    ignore(ok_alg)
    let to_sign = @cbor.encode(
      Array([
        Text("Signature"),
        Bytes(body_head),
        Bytes(sig_head),
        Bytes(external.to_owned()),
        Bytes(payload),
      ]),
    )
    if verifier.verify(to_sign[:], sig[:]) {
      return payload
    }
  }
  raise Signature
}

///|
/// Minimal `COSE_Key` representation (RFC 9052 §7) supporting RFC 9679 thumbprints.
#derive(Eq, Debug)
pub(all) enum CoseKey {
  Okp(crv~ : Int64, x~ : Bytes)
  Ec2(crv~ : Int64, x~ : Bytes, y~ : Bytes)
  Symmetric(k~ : Bytes)
  Akp(alg~ : Int64, pub_bytes~ : Bytes)
}

///|
/// Encode `CoseKey` as canonical deterministic CBOR map.
pub fn CoseKey::encode(self : CoseKey) -> Bytes {
  match self {
    Okp(crv~, x~) =>
      @cbor.encode(
        Map([(Int(1), Int(1)), (Int(-1), Int(crv)), (Int(-2), Bytes(x))]),
      )
    Ec2(crv~, x~, y~) =>
      @cbor.encode(
        Map([
          (Int(1), Int(2)),
          (Int(-1), Int(crv)),
          (Int(-2), Bytes(x)),
          (Int(-3), Bytes(y)),
        ]),
      )
    Symmetric(k~) => @cbor.encode(Map([(Int(1), Int(4)), (Int(-1), Bytes(k))]))
    Akp(alg~, pub_bytes~) =>
      @cbor.encode(
        Map([(Int(1), Int(7)), (Int(3), Int(alg)), (Int(-1), Bytes(pub_bytes))]),
      )
  }
}

///|
/// Compute RFC 9679 `COSE_Key` Thumbprint (base64url SHA-256 of canonical CBOR map).
pub fn CoseKey::thumbprint(self : CoseKey) -> String {
  let h = @sha2.Hasher::new(kind=Sha256)
  h.write(self.encode()[:])
  @base64.encode(h.finish()[:], kind=Url, padding=false)
}

///|
pub extend Refused with Eq::{equal, not_equal}

///|
pub extend Refused with Debug::{to_repr}

///|
pub extend Alg with Eq::{equal, not_equal}

///|
pub extend Alg with Debug::{to_repr}

///|
pub extend Message with Eq::{equal, not_equal}

///|
pub extend Message with Debug::{to_repr}
