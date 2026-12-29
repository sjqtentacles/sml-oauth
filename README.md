# sml-oauth

[![CI](https://github.com/sjqtentacles/sml-oauth/actions/workflows/ci.yml/badge.svg)](https://github.com/sjqtentacles/sml-oauth/actions/workflows/ci.yml)

OAuth 2.0 (RFC 6749) + PKCE (RFC 7636) as a pure sans-IO state machine for
Standard ML.

Part of the `sjqtentacles` monorepo of SML libraries. It builds on
[`sml-codec`](https://github.com/sjqtentacles/sml-codec) (Base64 + SHA-256 for
PKCE), [`sml-uri`](https://github.com/sjqtentacles/sml-uri) (URL building),
[`sml-json`](https://github.com/sjqtentacles/sml-json) (token response
parsing), and [`sml-random`](https://github.com/sjqtentacles/sml-random)
(seeded verifier generation).

## Features

- `OAuthPkce` — generate `{verifier, challenge, method}` from a deterministic
  seed. Challenge = `Base64.encodeUrl (Sha256.digest verifier)` per RFC 7636
  section 4.2. Verified against the RFC 7636 Appendix B test vector.
- `OAuthUrl` — authorization-endpoint URL builder with all required params
  (`response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`,
  `code_challenge`, `code_challenge_method`).
- `OAuthToken` — token record parsing from RFC 6749 section 5.1 JSON responses.
- `OAuthClient` — pure FSM: states `Idle | Authorizing | Exchanging |
  Authenticated | Refreshing | Failed`. `step` advances on events
  (`StartAuth`, `CodeReceived`, `TokenReceived`, `TokenExpired`,
  `RefreshReceived`, `Error`) and says when a request is due; `requestFor`
  builds that request from the new state.
- `OAuthRequest` — HTTP request records for the authorization-code and
  refresh-token grant types (form-encoded POST bodies).

## Status

Working — the PKCE test vector, authorization URL params, FSM transitions,
token JSON parsing, and mismatched-state reset are all covered by the test
suite.

## Portability

Pure Standard ML using only the Basis library (plus the vendored `sml-codec`,
`sml-uri`, `sml-json`, and `sml-random`) — no FFI, no threads, no sockets.
Verified on **MLton** and **Poly/ML**, with identical, deterministic output
across both.

`sml-json` parses JSON integers into an arbitrary-precision `IntInf.int`
(`JInt of IntInf.int`), so large numeric fields never overflow at parse time —
neither MLton's fixed-width default `int` (32-bit) nor Poly/ML's fixed-width
`int` (63-bit) is an arbitrary-precision type. `OAuthToken` narrows the numeric
`expires_in` field to a machine `int`; a negative value or one above 2^31-1
gives `NONE` (as if absent) on every compiler, keeping the output identical on
both.

## Building and testing

```sh
make test        # build + run the suite under MLton (default)
make test-poly   # run the suite under Poly/ML
make all-tests   # run under both
make clean
```

## Usage

```sml
(* Generate a PKCE pair from a seed. *)
val rng = Random.fromInt 42
val (pkce, rng') = OAuth.OAuthPkce.generate rng

(* Build the authorization URL. *)
val url = OAuth.OAuthUrl.authorizationUrl
  { endpoint = "https://auth.example.com/authorize",
    clientId = "client-123",
    redirectUri = "https://app.example.com/callback",
    scopes = ["read", "write"],
    state = "xyz",
    pkce = pkce }

(* Drive the FSM. *)
val session =
  { clientId = "client-123",
    redirectUri = "https://app.example.com/callback",
    tokenEndpoint = "https://auth.example.com/token",
    clientSecret = NONE }
val (state1, _) = OAuth.OAuthClient.step session
  OAuth.OAuthClient.Idle
  (OAuth.OAuthClient.StartAuth (pkce, "xyz"))
(* ... redirect the user; receive callback with code + state ... *)
val (state2, _) = OAuth.OAuthClient.step session state1
  (OAuth.OAuthClient.CodeReceived ("thecode", "xyz"))
val SOME request = OAuth.OAuthClient.requestFor session state2
(* ... execute the token exchange request; parse JSON ... *)
val (state3, _) = OAuth.OAuthClient.step session state2
  (OAuth.OAuthClient.TokenReceived tokenJson)
```

## Example

`make example` builds and runs [`examples/demo.sml`](examples/demo.sml), which
generates a PKCE pair from a literal seed, builds an authorization URL and a
token-exchange request, and drives `OAuthClient`'s FSM through
`Idle -> Authorizing -> Exchanging -> Authenticated -> Refreshing ->
Authenticated` using hand-built in-memory JSON token responses (no network
I/O; output is byte-identical under MLton and Poly/ML):

```
PKCE (seed=42):
  verifier  = fxYMuqHCrgjEIlgmXJPkS9PTCbBrrVBELETZp~o00jiNd-q9
  challenge = cxx5RRtJcTo6orih1rwsJT7-hQl14ejLbppiLqc8Kd8
  method    = S256
  Appendix B test vector matches: true

Authorization URL:
  https://auth.example.com/authorize?response_type=code&client_id=client-abc&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&scope=openid+profile&state=state-xyz&code_challenge=cxx5RRtJcTo6orih1rwsJT7-hQl14ejLbppiLqc8Kd8&code_challenge_method=S256

Token exchange request:
  POST https://auth.example.com/token
  body = grant_type=authorization_code&code=auth-code-1&redirect_uri=https%3A%2F%2Fapp.example.com%2Fcb&client_id=client-abc&code_verifier=fxYMuqHCrgjEIlgmXJPkS9PTCbBrrVBELETZp~o00jiNd-q9

Client FSM:
  StartAuth    : Authorizing  [-]
  CodeReceived : Exchanging  [request]
  TokenReceived: Authenticated {accessToken=at-001, tokenType=Bearer, expiresIn=3600, refreshToken=rt-001, scope=openid profile}  [-]
  TokenExpired  : Refreshing {accessToken=at-001, tokenType=Bearer, expiresIn=3600, refreshToken=rt-001, scope=openid profile}  [request]
  RefreshReceived: Authenticated {accessToken=at-002, tokenType=Bearer, expiresIn=1800, refreshToken=rt-001, scope=openid profile}  [-]

Mismatched-state CodeReceived resets to: Idle  [-]

fromJsonString on a raw response:
  {accessToken=at-999, tokenType=Bearer, expiresIn=60, refreshToken=NONE, scope=NONE}
```

## PKCE test vector

The library is verified against [RFC 7636 Appendix B](https://datatracker.ietf.org/doc/html/rfc7636#appendix-B):
verifier `"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"` produces challenge
`"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"`.

## Dependencies

- [`sml-codec`](https://github.com/sjqtentacles/sml-codec) — `Base64.encodeUrl`
  and `Sha256.digest` for PKCE.
- [`sml-uri`](https://github.com/sjqtentacles/sml-uri) — `Percent.encodeForm`
  for query string construction.
- [`sml-json`](https://github.com/sjqtentacles/sml-json) — token response
  parsing (transitively vendors `sml-parsec`).
- [`sml-random`](https://github.com/sjqtentacles/sml-random) — SplitMix64-based
  seeded verifier generation.

`sml-crypto` is intentionally NOT a dependency — PKCE only needs SHA-256 and
Base64URL, both provided by `sml-codec`.

## Installing with smlpkg

```sh
smlpkg add github.com/sjqtentacles/sml-oauth
smlpkg sync
```

Then reference the library basis from your own `.mlb`:

```
lib/github.com/sjqtentacles/sml-oauth/sml-oauth.mlb
```

## License

MIT. See [LICENSE](LICENSE).
