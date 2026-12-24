// L089-jwt-hs: io.jwt.verify_hs256, .verify_hs384, .verify_hs512. Its row is in DESIGN.md "Leaves".
//
// OPA v1.23.0 (v1/topdown/tokens.go builtinJWTVerifyHS) reads both operands as strings, splits the token
// into its three sections (core/jwt-token.js sections: no period, or a section count other than three, is
// OPA's error), and answers whether the signature section, base64url-decoded through that builtin (its
// failure is this builtin's error, message embedded), equals the HMAC of the header and payload sections
// joined by a period, keyed with the secret string's bytes. The header and payload are never decoded or
// read: the algorithm named in the header, the claims and their times play no part, so a token whose
// signature matches verifies whatever its sections say. A signature of the wrong length or content is
// simply false. A string's bytes are its UTF-8 encoding, a lone surrogate encoding as U+FFFD.

import { decodedSection, sectionBytes, sections } from '../core/jwt-token.js';
import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';
import { hmac } from './hmac.js';

/** The UTF-8 bytes of `text`, a lone surrogate as U+FFFD, as Go's []byte(string) has them. */
function utf8Bytes(text) {
  const bytes = [];
  for (const ch of text) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    const extra = cp < 0x80 ? 0 : cp < 0x800 ? 1 : cp < 0x10000 ? 2 : 3;
    if (extra === 0) {
      bytes.push(cp);
    } else {
      bytes.push(((0xf0 << (3 - extra)) & 0xff) | (cp >> (6 * extra)));
      for (let i = extra - 1; i >= 0; i -= 1) bytes.push(0x80 | ((cp >> (6 * i)) & 0x3f));
    }
  }
  return bytes;
}

for (const algorithm of ['sha256', 'sha384', 'sha512']) {
  const name = `io.jwt.verify_hs${algorithm.slice(3)}`;
  defineBuiltin(name, {
    fn: ([jwt, secret], bctx) => {
      const token = operandOf(name, 1, jwt, 'string');
      const key = operandOf(name, 2, secret, 'string');
      const [header, payload, signature] = sections(name, token);
      decodedSection(bctx, signature, '');
      const mac = hmac(algorithm, utf8Bytes(key), utf8Bytes(`${header}.${payload}`));
      const given = sectionBytes(signature);
      if (given.length !== mac.length) return false;
      let diff = 0;
      for (let i = 0; i < mac.length; i += 1) diff |= given[i] ^ mac[i];
      return diff === 0;
    },
  });
}
