(* oauth.sml

   Implementation of the OAUTH signature. Pure PKCE, URL building, token
   parsing, and the client FSM; no I/O. *)

structure OAuth :> OAUTH =
struct

  (* ---- PKCE (RFC 7636) ---- *)

  structure OAuthPkce =
  struct
    type pkce = { verifier : string, challenge : string, method : string }

    (* RFC 7636 section 4.1: verifier characters are unreserved [A-Z / a-z /
       0-9 / - . _ ~], length 43-128. We generate 48 chars from the alphabet. *)
    val alphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"

    (* challenge = Base64URL(SHA256(verifier)), no padding. *)
    fun challengeFor verifier =
      Base64.encodeUrl (Sha256.digest verifier)

    fun generate (rng : Random.t) =
      let
        val (verifier, rng') = Random.token rng alphabet 48
        val challenge = challengeFor verifier
      in
        ({ verifier = verifier, challenge = challenge, method = "S256" }, rng')
      end

    (* RFC 7636 Appendix B test vector. *)
    val testVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    val testChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  end

  (* ---- Authorization URL ---- *)

  structure OAuthUrl =
  struct
    (* Build a query string from (key, value) pairs, form-encoding values. *)
    fun buildQuery params =
      String.concatWith "&"
        (List.map (fn (k, v) =>
          Percent.encodeForm k ^ "=" ^ Percent.encodeForm v) params)

    fun authorizationUrl { endpoint, clientId, redirectUri, scopes, state, pkce } =
      let
        val { verifier = _, challenge, method } = pkce
        val params =
          [ ("response_type", "code"),
            ("client_id", clientId),
            ("redirect_uri", redirectUri),
            ("scope", String.concatWith " " scopes),
            ("state", state),
            ("code_challenge", challenge),
            ("code_challenge_method", method) ]
        val query = buildQuery params
      in
        endpoint ^ "?" ^ query
      end
  end

  (* ---- Token parsing ---- *)

  structure OAuthToken =
  struct
    type token =
      { accessToken  : string,
        tokenType    : string,
        expiresIn    : int option,
        refreshToken : string option,
        scope        : string option }

    (* Look up a string-valued key in a JSON object. *)
    fun strField kvs key =
      case List.find (fn (k, _) => k = key) kvs of
          NONE => NONE
        | SOME (_, Json.JStr s) => SOME s
        | SOME _ => NONE

    (* `Json.JInt` now carries an arbitrary-precision `IntInf.int`, so we
       narrow to a machine `int` here. OAuth numeric fields like `expires_in`
       (a lifetime in seconds) fit comfortably in a machine `int` on both
       MLton (fixed-width default int, 32-bit) and Poly/ML (fixed-width int,
       63-bit); a value outside this compiler's `Int` range yields NONE rather
       than raising `Overflow`. Equivalent to `Json.asInt` on the field value. *)
    fun intField kvs key =
      case List.find (fn (k, _) => k = key) kvs of
          NONE => NONE
        | SOME (_, Json.JInt n) => (SOME (IntInf.toInt n) handle Overflow => NONE)
        | SOME _ => NONE

    fun fromJson json =
      case json of
          Json.JObj kvs =>
            (case (strField kvs "access_token", strField kvs "token_type") of
                 (SOME at, SOME tt) =>
                   SOME { accessToken = at,
                          tokenType = tt,
                          expiresIn = intField kvs "expires_in",
                          refreshToken = strField kvs "refresh_token",
                          scope = strField kvs "scope" }
               | _ => NONE)
        | _ => NONE

    fun fromJsonString s =
      case Json.parseJson s of
          CharParsec.Ok json => fromJson json
        | CharParsec.Err _ => NONE
  end

  (* ---- HTTP request records ---- *)

  structure OAuthRequest =
  struct
    type request =
      { method  : string,
        url     : string,
        headers : (string * string) list,
        body    : string }

    fun buildBody params =
      String.concatWith "&"
        (List.map (fn (k, v) =>
          Percent.encodeForm k ^ "=" ^ Percent.encodeForm v) params)

    fun tokenExchange { tokenEndpoint, clientId, clientSecret, redirectUri,
                        code, pkce } =
      let
        val { verifier, challenge = _, method = _ } = pkce
        val params =
          [ ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirectUri),
            ("client_id", clientId),
            ("code_verifier", verifier) ]
        val params' =
          case clientSecret of
              NONE => params
            | SOME secret => ("client_secret", secret) :: params
        val headers =
          [("Content-Type", "application/x-www-form-urlencoded")]
      in
        { method = "POST", url = tokenEndpoint, headers = headers,
          body = buildBody params' }
      end

    fun refresh { tokenEndpoint, clientId, clientSecret, refreshToken } =
      let
        val params =
          [ ("grant_type", "refresh_token"),
            ("refresh_token", refreshToken),
            ("client_id", clientId) ]
        val params' =
          case clientSecret of
              NONE => params
            | SOME secret => ("client_secret", secret) :: params
        val headers =
          [("Content-Type", "application/x-www-form-urlencoded")]
      in
        { method = "POST", url = tokenEndpoint, headers = headers,
          body = buildBody params' }
      end
  end

  (* ---- Client FSM ---- *)

  structure OAuthClient =
  struct
    datatype state =
        Idle
      | Authorizing of OAuthPkce.pkce * string
      | Exchanging of OAuthPkce.pkce * string * string
      | Authenticated of OAuthToken.token
      | Refreshing of OAuthToken.token
      | Failed of string

    datatype event =
        StartAuth of OAuthPkce.pkce * string
      | CodeReceived of string * string
      | TokenReceived of Json.json
      | TokenExpired
      | RefreshReceived of Json.json
      | Error of string

    (* The step function is pure; the returned unit option is SOME () when
       the caller should perform an HTTP request (the request shape is
       determined by the state/event; the caller constructs the concrete
       OAuthRequest using the session params). *)
    fun step _ state event =
      case (state, event) of
          (Idle, StartAuth (pkce, stateParam)) =>
            (Authorizing (pkce, stateParam), NONE)
        | (Authorizing (pkce, expectedState), CodeReceived (code, recvState)) =>
            if recvState = expectedState then
              (Exchanging (pkce, code, expectedState), SOME ())
            else
              (* Mismatched state: reset to Idle, never exchange. *)
              (Idle, NONE)
        | (Exchanging _, TokenReceived json) =>
            (case OAuthToken.fromJson json of
                 SOME token => (Authenticated token, NONE)
               | NONE => (Failed "invalid token response", NONE))
        | (Authenticated token, TokenExpired) =>
            (Refreshing token, SOME ())
        | (Refreshing _, RefreshReceived json) =>
            (case OAuthToken.fromJson json of
                 SOME token => (Authenticated token, NONE)
               | NONE => (Failed "invalid refresh response", NONE))
        | (_, Error msg) => (Failed msg, NONE)
        | _ => (state, NONE)
  end

end
