// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn magnitude(n : Int32) -> Bytes {
  let digits : Array[Byte] = []
  let mut m = n
  if m == 0 {
    digits.push(b'\x00')
  }
  while m > 0 {
    digits.push((m % 256).to_byte())
    m = m / 256
  }
  let out = Buffer()
  for i in 0..<digits.length() {
    out.write_byte(digits[digits.length() - 1 - i])
  }
  out.to_bytes()
}

///|
fn content_info_der(arcs : Array[Int32], body : Bytes) -> Bytes {
  @asn1.sequence([@asn1.oid(arcs), @asn1.explicit(0, body)])
}

///|
/// Write a PKCS#12 container holding `certs` and optional PKCS#8 `key`.
pub fn build(
  certs~ : ArrayView[Bytes],
  key~ : Bytes?,
  passphrase~ : StringView,
  salt~ : BytesView,
  iv~ : BytesView,
  mac_salt~ : BytesView,
  scheme~ : @pbe.Scheme = Aes256Cbc,
  rounds~ : Int32 = 10_000,
  mac_rounds~ : Int32 = 10_000,
) -> Bytes raise Refused {
  let bags = Buffer()
  for c in certs {
    bags.write_bytesview(
      @asn1.sequence([
        @asn1.oid(oid_cert_bag),
        @asn1.explicit(
          0,
          @asn1.sequence([
            @asn1.oid(oid_x509_certificate),
            @asn1.explicit(0, @asn1.octet_string(c)),
          ]),
        ),
      ])[:],
    )
  }
  let cert_plain = @asn1.sequence([bags.to_bytes()])
  let cert_sealed = @pbe.encrypt(
    cert_plain[:],
    passphrase~,
    salt~,
    iv~,
    scheme~,
    rounds~,
  ) catch {
    @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
    @pbe.Passphrase => raise Passphrase
  }
  let opened = @pbe.Encrypted::parse(cert_sealed[:]) catch {
    @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
    @pbe.Passphrase => raise Passphrase
  }
  let scheme_der = opened.algorithm() catch {
    @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
    @pbe.Passphrase => raise Passphrase
  }
  let parts : Array[Bytes] = [
    content_info_der(
      oid_encrypted_data,
      @asn1.sequence([
        @asn1.integer(b"\x00"),
        @asn1.sequence([
          @asn1.oid(oid_data),
          scheme_der,
          @asn1.tlv(0x80, opened.body),
        ]),
      ]),
    ),
  ]
  match key {
    Some(k) => {
      let shrouded = @pbe.encrypt(
        k[:],
        passphrase~,
        salt~,
        iv~,
        scheme~,
        rounds~,
      ) catch {
        @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
        @pbe.Passphrase => raise Passphrase
      }
      let contents = @asn1.sequence([
        @asn1.sequence([
          @asn1.oid(oid_shrouded_key_bag),
          @asn1.explicit(0, shrouded),
        ]),
      ])
      parts.push(content_info_der(oid_data, @asn1.octet_string(contents)))
    }
    None => ()
  }
  let auth_safe = @asn1.sequence(parts)
  let mac_key = @pbe.pkcs12_key_with(
    prf=Sha256,
    passphrase,
    mac_salt,
    id=3,
    rounds=mac_rounds,
    len=32,
  ) catch {
    @pbe.Malformed(m) | @pbe.Unsupported(m) => raise Malformed(m)
    @pbe.Passphrase => raise Passphrase
  }
  let digest = @hmac.mac(mac_key[:], auth_safe[:], () => hasher(Sha256))
  let mac = @asn1.sequence([
    @asn1.sequence([
      @asn1.sequence([@asn1.oid(oid_sha256), @asn1.null()]),
      @asn1.octet_string(digest),
    ]),
    @asn1.octet_string(mac_salt.to_owned()),
    @asn1.integer(magnitude(mac_rounds)),
  ])
  @asn1.sequence([
    @asn1.integer(b"\x03"),
    content_info_der(oid_data, @asn1.octet_string(auth_safe)),
    mac,
  ])
}

///|
/// Build a modern PKCS#12 PFX authenticated with RFC 9579 PBMAC1 (PBKDF2-HMAC-SHA256).
pub fn build_pbmac1(
  certs~ : ArrayView[Bytes],
  key~ : Bytes?,
  passphrase~ : StringView,
  salt~ : BytesView,
  iv~ : BytesView,
  mac_salt~ : BytesView,
  scheme~ : @pbe.Scheme = Aes256Cbc,
  rounds~ : Int32 = 10_000,
  mac_rounds~ : Int32 = 10_000,
) -> Bytes raise Refused {
  let base = build(
    certs~,
    key~,
    passphrase~,
    salt~,
    iv~,
    mac_salt~,
    scheme~,
    rounds~,
    mac_rounds~,
  )
  let pfx = parse(base[:])
  let mac_key = @pbkdf2.key(
    @utf8.encode(passphrase)[:],
    mac_salt,
    () => hasher(Sha256),
    rounds=mac_rounds,
    len=32,
  )
  let digest = @hmac.mac(mac_key[:], pfx.auth_safe, () => hasher(Sha256))
  let kdf_alg = @asn1.sequence([
    @asn1.oid(oid_pbkdf2),
    @asn1.sequence([
      @asn1.octet_string(mac_salt.to_owned()),
      @asn1.integer(magnitude(mac_rounds)),
      @asn1.integer(magnitude(32)),
      @asn1.sequence([@asn1.oid(oid_hmac_sha256), @asn1.null()]),
    ]),
  ])
  let pbmac1_alg = @asn1.sequence([
    @asn1.oid(oid_pbmac1),
    @asn1.sequence([
      kdf_alg,
      @asn1.sequence([@asn1.oid(oid_hmac_sha256), @asn1.null()]),
    ]),
  ])
  let mac = @asn1.sequence([
    @asn1.sequence([pbmac1_alg, @asn1.octet_string(digest)]),
    @asn1.octet_string(b""),
    @asn1.integer(magnitude(1)),
  ])
  @asn1.sequence([
    @asn1.integer(b"\x03"),
    content_info_der(oid_data, @asn1.octet_string(pfx.auth_safe.to_owned())),
    mac,
  ])
}

///|
pub using @pbe {type Prf, type Scheme}
