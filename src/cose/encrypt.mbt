// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// COSE_Encrypt0 (RFC 9052 §5.3).

///|
fn encrypt_structure(head : Bytes, external : BytesView) -> Bytes {
  @cbor.encode(
    Array([Text("Encrypt0"), Bytes(head), Bytes(external.to_owned())]),
  )
}

///|
pub fn encrypt0(
  payload : BytesView,
  alg~ : Alg,
  key~ : BytesView,
  iv~ : BytesView,
  kid? : BytesView,
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  if key.length() != alg.key_size() {
    raise Key
  }
  if iv.length() != 12 {
    raise Malformed(
      "an IV of \{iv.length()} octets for GCM, which wants twelve",
    )
  }
  let head = header(alg, kid, Some(iv))
  let aad = encrypt_structure(head, external)
  let cipher = @aes.Cipher::new(key) catch { _ => raise Key }
  let gcm = @gcm.Gcm::new(cipher, tag=16) catch {
    _ => raise Malformed("GCM refused the parameters")
  }
  let body = gcm.seal(nonce=iv, plain=payload, aad=aad[:])
  @cbor.encode(Tag(16UL, Array([Bytes(head), Map([]), Bytes(body)])))
}

///|
pub fn decrypt0(
  octets : BytesView,
  alg~ : Alg,
  key~ : BytesView,
  external~ : BytesView = b"",
) -> Bytes raise Refused {
  let message = parse(octets, tag=16UL)
  header_alg(message.head, alg) |> ignore
  if key.length() != alg.key_size() {
    raise Key
  }
  let header_value = @cbor.decode(message.head[:]) catch {
    Malformed(m) => raise Malformed("the head header: " + m)
    Unsupported(m) => raise Unsupported("the head header: " + m)
  }
  let iv = match header_value.get(Int(5)) {
    Some(held) =>
      match held.bytes() {
        Some(octets) => octets
        None => raise Malformed("the head header's IV is not a byte string")
      }
    None => raise Malformed("the head header carries no IV")
  }
  if iv.length() != 12 {
    raise Malformed(
      "an IV of \{iv.length()} octets for GCM, which wants twelve",
    )
  }
  let aad = encrypt_structure(message.head, external)
  let cipher = @aes.Cipher::new(key) catch { _ => raise Key }
  let gcm = @gcm.Gcm::new(cipher, tag=16) catch {
    _ => raise Malformed("GCM refused the parameters")
  }
  gcm.open(nonce=iv[:], cipher=message.tail[:], aad=aad[:]) catch {
    _ => raise Signature
  }
}
