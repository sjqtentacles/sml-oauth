(* oauth.sig

   OAuth 2.0 (RFC 6749) + PKCE (RFC 7636) as a pure sans-IO state machine.

   The library is split into five modules:

     - `OAuthPkce`    -- generate a PKCE {verifier, challenge, method} triple
       from secure random bytes that the caller supplies. The challenge is
       `Base64.encodeUrl (Sha256.digest verifier)` per RFC 7636 section 4.2.
       `method` is always `"S256"`; callers that prefer `"plain"` may set the
       challenge to the verifier directly.
     - `OAuthUrl`     -- build the authorization-endpoint URL with all required
       query parameters (response_type=code, client_id, redirect_uri, scope,
       state, code_challenge, code_challenge_method).
     - `OAuthToken`   -- the token record `{accessToken, tokenType, expiresIn,
       refreshToken, scope}`; `fromJson` parses the RFC 6749 section 5.1
       successful token response.
     - `OAuthClient`  -- the pure FSM. States: `Idle | Authorizing of pkce * state |
       Exchanging of pkce * code * state | Authenticated of token |
       Refreshing of token | Failed of string`.
       `step : config -> state -> event -> state * unit option` advances the
       machine and returns `SOME ()` when a request is due;
       `requestFor : config -> state -> request option` builds that request
       from the new state, for the caller to execute.
     - `OAuthRequest` -- HTTP request records for the token exchange and
       refresh grant types, constructed from the session parameters.

   The library uses `sml-codec` (Base64 + SHA-256) for PKCE, `sml-uri` for URL
   construction, and `sml-json` for token response parsing. `sml-crypto` is NOT needed (PKCE uses only
   SHA-256 + Base64URL, both in sml-codec). *)

signature OAUTH =
sig

  (* ---- PKCE (RFC 7636) ---- *)

  structure OAuthPkce : sig
    type pkce = { verifier : string, challenge : string, method : string }

    (* Raised by `generate`; the string says what is wrong with the bytes. *)
    exception Entropy of string

    (* Make a PKCE triple from random bytes. The verifier is their Base64URL
       form without padding (RFC 7636 section 4.1), 43 characters for 32 bytes;
       the challenge is Base64URL(SHA256(verifier)) without padding; method is
       "S256".
       The verifier is a secret, so the argument must be 32 to 96 bytes taken
       from the operating system's secure generator (such as /dev/urandom) for
       this one call. Raises Entropy for any other length. It cannot tell
       whether the bytes are really random. *)
    val generate : string -> pkce

    (* Compute the challenge for a known verifier (RFC 7636 Appendix B test
       vector uses this). challenge = Base64.encodeUrl (Sha256.digest v). *)
    val challengeFor : string -> string

    (* The RFC 7636 Appendix B test vector. *)
    val testVerifier  : string
    val testChallenge : string
  end

  (* ---- Authorization URL (RFC 6749 section 3.1 / 4.1.1) ---- *)

  structure OAuthUrl : sig
    (* Build the authorization URL. `endpoint` is the authorization server's
       endpoint; `redirectUri`, `scopes`, `state`, and `pkce` are the session
       parameters. `state` protects the callback against forged requests, so
       make it from fresh secure random bytes too, for example
       `Base64.encodeUrl` of 16 of them. The returned URL has response_type=code and all params
       form-encoded. A query already present in `endpoint` is kept, and `scope`
       is left out when `scopes` is empty. *)
    val authorizationUrl :
      { endpoint    : string,
        clientId    : string,
        redirectUri : string,
        scopes      : string list,
        state       : string,
        pkce        : OAuthPkce.pkce } -> string
  end

  (* ---- Token (RFC 6749 section 5.1) ---- *)

  structure OAuthToken : sig
    type token =
      { accessToken  : string,
        tokenType    : string,
        expiresIn    : int option,
        refreshToken : string option,
        scope        : string option }

    (* Parse a successful token response JSON object. Returns NONE if
       access_token or token_type is missing. expiresIn is parsed from the
       optional `expires_in` integer field, narrowed from the parser's
       arbitrary-precision `IntInf.int` to a machine `int`; a negative value
       or one above 2^31-1 gives NONE (as if the field were absent) on every
       compiler. *)
    val fromJson : Json.json -> token option

    (* Convenience: parse a JSON string. *)
    val fromJsonString : string -> token option
  end

  (* ---- HTTP request records ---- *)

  structure OAuthRequest : sig
    (* A simple HTTP request record the caller executes. *)
    type request =
      { method  : string,                 (* "POST"                      *)
        url     : string,                 (* token endpoint URL          *)
        headers : (string * string) list, (* Content-Type, Authorization *)
        body    : string }                (* form-encoded body           *)

    (* Token exchange request (authorization_code grant) per RFC 6749 4.1.3. *)
    val tokenExchange :
      { tokenEndpoint : string,
        clientId      : string,
        clientSecret  : string option,
        redirectUri   : string,
        code          : string,
        pkce          : OAuthPkce.pkce } -> request

    (* Refresh request (refresh_token grant) per RFC 6749 6. *)
    val refresh :
      { tokenEndpoint : string,
        clientId      : string,
        clientSecret  : string option,
        refreshToken  : string } -> request
  end

  (* ---- Client FSM ---- *)

  structure OAuthClient : sig
    datatype state =
        Idle
      | Authorizing of OAuthPkce.pkce * string   (* pkce, state            *)
      | Exchanging of OAuthPkce.pkce * string * string  (* pkce, code, state *)
      | Authenticated of OAuthToken.token
      | Refreshing of OAuthToken.token
      | Failed of string

    datatype event =
        StartAuth of OAuthPkce.pkce * string     (* pkce, state            *)
      | CodeReceived of string * string          (* code, state            *)
      | TokenReceived of Json.json
      | TokenExpired
      | RefreshReceived of Json.json
      | Error of string

    (* Advance the FSM. Returns the next state and `SOME ()` if the caller
       should now make an HTTP request, which `requestFor` builds from the
       next state.
       On `CodeReceived` with a mismatched state, the machine resets to Idle
       and returns NONE (security: never exchange a code from a mismatched
       state). `TokenExpired` on a token without a refresh token gives
       `Failed "no refresh token"`, since the user has to authorize again. When
       a refresh response omits `refresh_token` or `scope`, the previous value
       is kept. *)
    val step : { clientId : string, redirectUri : string,
                 tokenEndpoint : string, clientSecret : string option }
               -> state -> event -> state * unit option

    (* The HTTP request a state is waiting on: the code exchange in
       `Exchanging`, the refresh in `Refreshing`, NONE in every other state. *)
    val requestFor : { clientId : string, redirectUri : string,
                       tokenEndpoint : string, clientSecret : string option }
                     -> state -> OAuthRequest.request option
  end
end
