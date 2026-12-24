# L089-jwt-hs: io.jwt.verify_hs256, .verify_hs384, .verify_hs512

The three builtins are OPA v1.23.0's (`v1/topdown/tokens.go`, `builtinJWTVerifyHS`): each takes the
token and the secret as strings (operands 1 and 2), splits the token into its three sections — no
period is `encoded JWT had no period separators`, any other section count is `encoded JWT must have
3 sections, found N` — and answers whether the signature section, base64url-decoded through that
builtin (its failure is this builtin's error, the message embedded), equals the HMAC of
`header.payload` keyed with the secret's bytes, SHA-256, SHA-384 or SHA-512 by the builtin's name.

The header and payload are never decoded or read: the algorithm the header names, the claims and
their times play no part, so a token whose signature matches verifies whatever its sections say,
and an HS256 token checked as HS512 is simply false. A signature of the wrong length or content is
false, not an error. A string's bytes are its UTF-8 encoding, a lone surrogate encoding as U+FFFD.
The HMAC itself is L087-hmac's `hmac` export; the section splitting and decoding are
`core/jwt-token.js`, shared with L088-jwt-decode.

Tests: `test/L089-jwt-hs.js` (expected outcomes are OPA v1.23.0's).
