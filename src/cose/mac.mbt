// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// COSE_Mac0 (RFC 9052 §6.3).

///|
fn mac_structure(
  head : Bytes,
  external : BytesView,
  payload : BytesView,
) -> Bytes {
  @cbor.encode(
    Array([
      Text("MAC0"),
      Bytes(head),
      Bytes(external.to_owned()),
      Bytes(payload.to_owned()),
    ]),
  )
}

///|
pub struct Keyed {
  make : () -> &@spec.Mac
}

///|
pub fn mac(make : () -> &@spec.Mac) -> Keyed {
  { make, }
}

///|
pub extend Keyed with @spec.Signer::{sign}

///|
pub impl @spec.Signer for Keyed with fn sign(self : Keyed, msg : BytesView) -> Bytes {
  let m = (self.make)()
  m.write(msg)
  m.finish()
}

///|
pub extend Keyed with @spec.Verifier::{verify}

///|
pub impl @spec.Verifier for Keyed with fn verify(
  self : Keyed,
  msg : BytesView,
  tag : BytesView,
) -> Bool {
  let m = (self.make)()
  m.write(msg)
  @spec.eq(m.finish()[:], tag)
}

///|
pub fn mac0(
  payload : BytesView,
  alg~ : Alg,
  tagger : &@spec.Signer,
  kid? : BytesView,
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  if alg != HS256 {
    raise Unsupported("a MAC with " + alg.name())
  }
  let head = header(alg, kid, None)
  let tag = tagger.sign(mac_structure(head, external, payload)[:])
  @cbor.encode(
    Tag(
      17UL,
      Array([Bytes(head), Map([]), Bytes(payload.to_owned()), Bytes(tag)]),
    ),
  )
}

///|
pub fn verify_mac0(
  octets : BytesView,
  alg~ : Alg,
  verifier : &@spec.Verifier,
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  let message = parse(octets, tag=17UL)
  header_alg(message.head, alg) |> ignore
  let structure = mac_structure(message.head, external, message.payload)
  if !verifier.verify(structure[:], message.tail[:]) {
    raise Signature
  }
  message.payload
}
