// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// JOSE-HPKE integrated encryption (draft-ietf-jose-hpke-encrypt).

///|
/// Seal a payload directly to an X25519 recipient public key using HPKE Base mode
/// (`DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / AES-128-GCM`).
/// Returns a compact JWE-style token with `alg: "HPKE-Base-X25519-SHA256-AES128GCM"`.
pub fn seal_hpke(
  plain : BytesView,
  recipient_pub~ : BytesView,
  ephemeral_priv~ : BytesView,
  info~ : BytesView = b"",
) -> String raise Refused {
  let suite = @hpke.Suite::x25519_aes128()
  let (enc, ctx) = @hpke.setup_base_s_with(
    suite, recipient_pub, info, ephemeral_priv,
  ) catch {
    _ => raise Malformed("invalid HPKE recipient or ephemeral key")
  }
  let head_map : Map[String, Json] = Map([])
  head_map["alg"] = Json::string("HPKE-Base-X25519-SHA256-AES128GCM")
  head_map["enc"] = Json::string("int")
  let head = b64(@utf8.encode(@json.dumps(Json::object(head_map))))
  let ct = ctx.seal(@utf8.encode(head)[:], plain) catch {
    _ => raise Malformed("HPKE seal failed")
  }
  head + "." + b64(enc[:]) + "..." + b64(ct[:])
}

///|
/// Open a compact JOSE-HPKE token sealed with `seal_hpke`.
pub fn open_hpke(
  token : StringView,
  recipient_priv~ : BytesView,
  info~ : BytesView = b"",
) -> Bytes raise Refused {
  let parts = split(token)
  let (head, enc_b64, iv_b64, ct_b64, tag_b64) = match parts {
    [h, e, i, c, t] => (h, e, i, c, t)
    _ =>
      raise Malformed("a compact JOSE-HPKE token has five dot-separated parts")
  }
  if iv_b64 != "" || ct_b64 != "" {
    raise Malformed(
      "JOSE-HPKE integrated mode leaves iv and ciphertext slots empty",
    )
  }
  let fields = object_of(b64_decode(head), "header")
  match fields.get("alg") {
    Some(String("HPKE-Base-X25519-SHA256-AES128GCM")) => ()
    _ => raise Unsupported("unexpected JOSE-HPKE algorithm")
  }
  let suite = @hpke.Suite::x25519_aes128()
  let enc = b64_decode(enc_b64)
  let ct = b64_decode(tag_b64)
  let ctx = @hpke.setup_base_r(suite, enc[:], recipient_priv, info) catch {
    _ => raise Key
  }
  ctx.open(@utf8.encode(head)[:], ct[:]) catch {
    _ => raise Key
  }
}
