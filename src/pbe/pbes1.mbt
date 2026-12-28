// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn pbes1_params(v : BytesView) -> (Bytes, Int32) raise Refused {
  let seq = @asn1.only(v) catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if seq.tag != 0x30 {
    raise Malformed("PBES1 parameters are not a SEQUENCE")
  }
  let items = seq.items() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if items.length() != 2 {
    raise Malformed("PBES1 parameters are not a salt and a round count")
  }
  let salt = items[0].octets() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  let rounds = items[1].int() catch {
    @asn1.Malformed(m) | @asn1.Unsupported(m) => raise Malformed(m)
  }
  if rounds < (1 : BigInt) || rounds > (10_000_000 : BigInt) {
    raise Malformed("PBES1 round count out of range")
  }
  if salt.length() == 0 {
    raise Malformed("PBES1 without a salt")
  }
  (salt.to_owned(), rounds.to_int())
}

///|
fn pbes1_shape(alg : String) -> (Int32, Int32) raise Refused {
  match alg {
    a if a == pbe_3des => (24, 0)
    a if a == pbe_2des => (16, 0)
    a if a == pbe_rc2_40 => (5, 40)
    a if a == pbe_rc2_128 => (16, 128)
    a if a == pbe_md5_des || a == pbe_sha1_des => (8, 0)
    a => raise Unsupported("encryption algorithm " + a)
  }
}

///|
fn block_of(alg : String) -> Int32 {
  match alg {
    a if a == pbe_3des || a == pbe_2des => 8
    a if a == pbe_rc2_40 || a == pbe_rc2_128 => 8
    a if a == pbe_md5_des || a == pbe_sha1_des => 8
    _ => 16
  }
}

///|
fn rc2_cbc(
  key : BytesView,
  iv : BytesView,
  input : BytesView,
  bits : Int32,
  decrypt~ : Bool,
) -> Bytes raise Refused {
  if decrypt {
    if input.length() == 0 || input.length() % 8 != 0 {
      raise Malformed("an RC2 ciphertext that is not whole blocks")
    }
    let out = Buffer()
    let mut chain = iv.to_owned()
    let mut off = 0
    while off < input.length() {
      let block = input[off:off + 8]
      let opened = rc2_block(key, bits, block, decrypt=true)
      for i in 0..<8 {
        out.write_byte((opened[i].to_int() ^ chain[i].to_int()).to_byte())
      }
      chain = block.to_owned()
      off = off + 8
    }
    let padded = out.to_bytes()
    let pad = padded[padded.length() - 1].to_int()
    if pad < 1 || pad > 8 {
      raise Passphrase
    }
    for i in 1..<=pad {
      if padded[padded.length() - i].to_int() != pad {
        raise Passphrase
      }
    }
    padded[:padded.length() - pad].to_owned()
  } else {
    let pad = 8 - input.length() % 8
    let body = Buffer()
    body.write_bytesview(input)
    for _ in 0..<pad {
      body.write_byte(pad.to_byte())
    }
    let padded = body.to_bytes()
    let out = Buffer()
    let mut chain = iv.to_owned()
    let mut off = 0
    while off < padded.length() {
      let block = Buffer()
      for i in 0..<8 {
        block.write_byte(
          (padded[off + i].to_int() ^ chain[i].to_int()).to_byte(),
        )
      }
      let out_block = rc2_block(key, bits, block.to_bytes()[:], decrypt=false)
      out.write_bytesview(out_block[:])
      chain = out_block
      off = off + 8
    }
    out.to_bytes()
  }
}
