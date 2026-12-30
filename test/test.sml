(* Tests for sml-oauth.

   Covers: PKCE (RFC 7636 Appendix B vector), authorization URL params, FSM
   transitions, token JSON parsing (RFC 6749 section 5.1), and mismatched
   state reset. *)

structure OAuthTests =
struct
  open Harness

  fun run () =
    let
      val () = section "PKCE RFC 7636 Appendix B vector"

      (* The critical test: the known verifier must produce the known
         challenge via Base64URL(SHA256(verifier)). *)
      val v = OAuth.OAuthPkce.testVerifier
      val expectedC = OAuth.OAuthPkce.testChallenge
      val actualC = OAuth.OAuthPkce.challengeFor v
      val () = checkString "PKCE challenge for Appendix B verifier"
        (expectedC, actualC)

      (* The verifier itself is the documented one. *)
      val () = checkString "Appendix B verifier"
        ("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", v)

      val () = section "PKCE generation"

      (* The 32 octets of RFC 7636 Appendix B *)
      val octets = String.implode (List.map Char.chr
        [116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186,
         22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121])
      val pk1 = OAuth.OAuthPkce.generate octets
      val () = checkString "Appendix B octets give its verifier" (v, #verifier pk1)
      val () = checkString "Appendix B octets give its challenge" (expectedC, #challenge pk1)
      fun zeros n = CharVector.tabulate (n, fn _ => #"\000")
      fun rejects n =
        (ignore (OAuth.OAuthPkce.generate (zeros n)); false)
        handle OAuth.OAuthPkce.Entropy _ => true
      val () = checkBool "no bytes are refused" (true, rejects 0)
      val () = checkBool "31 bytes are refused" (true, rejects 31)
      val () = checkBool "97 bytes are refused" (true, rejects 97)
      val () = checkString "96 bytes give the longest verifier, 128 characters"
        ("128", Int.toString (String.size (#verifier (OAuth.OAuthPkce.generate (zeros 96)))))
      val () = checkString "method is S256" ("S256", #method pk1)
      (* Verifier length 43-128 per RFC 7636 section 4.1. *)
      val vlen = String.size (#verifier pk1)
      val () = checkBool "verifier length in [43,128]"
        (true, vlen >= 43 andalso vlen <= 128)
      (* Challenge = Base64URL(SHA256(verifier)) re-derivation matches. *)
      val () = checkString "challenge matches re-derivation"
        (OAuth.OAuthPkce.challengeFor (#verifier pk1), #challenge pk1)

      val () = section "authorization URL"

      val pkce =
        { verifier = "test-verifier-123456789012345678901234567890123456",
          challenge = "test-challenge",
          method = "S256" }
      val url = OAuth.OAuthUrl.authorizationUrl
        { endpoint = "https://auth.example.com/authorize",
          clientId = "client-123",
          redirectUri = "https://app.example.com/callback",
          scopes = ["read", "write"],
          state = "xyz-state-abc",
          pkce = pkce }
      val () = checkBool "URL has endpoint prefix"
        (true, String.isPrefix "https://auth.example.com/authorize?" url)
      val () = checkBool "URL has response_type=code"
        (true, String.isSubstring "response_type=code" url)
      val () = checkBool "URL has client_id"
        (true, String.isSubstring "client_id=client-123" url)
      val () = checkBool "URL has redirect_uri"
        (true, String.isSubstring "redirect_uri=https%3A%2F%2Fapp.example.com%2Fcallback" url)
      val () = checkBool "URL has scope"
        (true, String.isSubstring "scope=read+write" url
             orelse String.isSubstring "scope=read%20write" url)
      val () = checkBool "URL has state"
        (true, String.isSubstring "state=xyz-state-abc" url)
      val () = checkBool "URL has code_challenge"
        (true, String.isSubstring "code_challenge=test-challenge" url)
      val () = checkBool "URL has code_challenge_method"
        (true, String.isSubstring "code_challenge_method=S256" url)

      val () = section "token JSON parse (RFC 6749 section 5.1)"

      (* RFC 6749 section 5.1 example response. *)
      val tokenJson =
        "{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"example\",\"expires_in\":3600,\"refresh_token\":\"tGzv3JOkF0XG5Qx2TlKWIA\",\"example_parameter\":\"example_value\"}"
      val tokenOpt = OAuth.OAuthToken.fromJsonString tokenJson
      val () =
        case tokenOpt of
            NONE => checkBool "token parsed" (true, false)
          | SOME t =>
              (checkString "access_token"
                 ("2YotnFZFEjr1zCsicMWpAA", #accessToken t);
               checkString "token_type" ("example", #tokenType t);
               (case #expiresIn t of
                    SOME e => checkInt "expires_in" (3600, e)
                  | NONE => checkBool "expires_in present" (true, false));
               (case #refreshToken t of
                    SOME r => checkString "refresh_token"
                                ("tGzv3JOkF0XG5Qx2TlKWIA", r)
                  | NONE => checkBool "refresh_token present" (true, false)))

      (* Minimal token without optional fields. *)
      val minJson = "{\"access_token\":\"abc\",\"token_type\":\"Bearer\"}"
      val minOpt = OAuth.OAuthToken.fromJsonString minJson
      val () =
        case minOpt of
            SOME t =>
              (checkString "minimal access_token" ("abc", #accessToken t);
               checkString "minimal token_type" ("Bearer", #tokenType t);
               checkBool "minimal no expires_in"
                 (true, not (Option.isSome (#expiresIn t)));
               checkBool "minimal no refresh_token"
                 (true, not (Option.isSome (#refreshToken t))))
          | NONE => checkBool "minimal token parsed" (true, false)

      (* Missing access_token -> NONE. *)
      val badJson = "{\"token_type\":\"Bearer\"}"
      val () = checkBool "missing access_token -> NONE"
        (true, not (Option.isSome (OAuth.OAuthToken.fromJsonString badJson)))

      (* Large-integer boundary: sml-json's JInt is now arbitrary-precision
         (IntInf.int), so a huge `expires_in` parses losslessly and does NOT
         crash. OAuthToken narrows it to a machine `int`; a literal past the
         fixed-width `Int` range of BOTH MLton (32-bit default) and Poly/ML
         (63-bit) -- 99999999999999999999 (~1e20 > 2^63) -- narrows to NONE
         identically on both compilers, so this run stays byte-identical. The
         rest of the token (a plain string field) still parses. *)
      val bigJson =
        "{\"access_token\":\"BIG\",\"token_type\":\"Bearer\",\"expires_in\":99999999999999999999}"
      val bigOpt = OAuth.OAuthToken.fromJsonString bigJson
      val () =
        case bigOpt of
            SOME t =>
              (checkString "big expires_in token still parses" ("BIG", #accessToken t);
               checkBool "big expires_in narrows to NONE"
                 (true, not (Option.isSome (#expiresIn t))))
          | NONE => checkBool "big expires_in token still parses" (true, false)

      val () = section "FSM transitions"

      val session =
        { clientId = "client-123",
          redirectUri = "https://app.example.com/callback",
          tokenEndpoint = "https://auth.example.com/token",
          clientSecret = NONE }

      (* Idle --StartAuth--> Authorizing *)
      val pkce2 =
        { verifier = "v", challenge = "c", method = "S256" }
      val (s1, r1) = OAuth.OAuthClient.step session
        OAuth.OAuthClient.Idle
        (OAuth.OAuthClient.StartAuth (pkce2, "state123"))
      val () =
        case s1 of
            OAuth.OAuthClient.Authorizing (p, st) =>
              (checkString "FSM Authorizing pkce" ("v", #verifier p);
               checkString "FSM Authorizing state" ("state123", st))
          | _ => checkBool "FSM Idle->Authorizing" (true, false)
      val () = checkBool "FSM StartAuth no request" (true, r1 = NONE)

      (* Authorizing --CodeReceived(matching state)--> Exchanging *)
      val (s2, r2) = OAuth.OAuthClient.step session s1
        (OAuth.OAuthClient.CodeReceived ("thecode", "state123"))
      val () =
        case s2 of
            OAuth.OAuthClient.Exchanging (p, code, st) =>
              (checkString "FSM Exchanging pkce" ("v", #verifier p);
               checkString "FSM Exchanging code" ("thecode", code);
               checkString "FSM Exchanging state" ("state123", st))
          | _ => checkBool "FSM Authorizing->Exchanging" (true, false)
      val () = checkBool "FSM CodeReceived triggers request" (true, r2 = SOME ())

      (* Exchanging --TokenReceived--> Authenticated *)
      val tokenJson2 =
        "{\"access_token\":\"AT123\",\"token_type\":\"Bearer\",\"expires_in\":3600,\"refresh_token\":\"RT123\",\"scope\":\"read\"}"
      val (s3, r3) = OAuth.OAuthClient.step session s2
        (OAuth.OAuthClient.TokenReceived
           (case Json.parseJson tokenJson2 of CharParsec.Ok j => j
                                             | _ => Json.JNull))
      val () =
        case s3 of
            OAuth.OAuthClient.Authenticated t =>
              checkString "FSM Authenticated token" ("AT123", #accessToken t)
          | _ => checkBool "FSM Exchanging->Authenticated" (true, false)
      val () = checkBool "FSM TokenReceived no request" (true, r3 = NONE)

      (* Authenticated --TokenExpired--> Refreshing *)
      val (s4, r4) = OAuth.OAuthClient.step session s3
        OAuth.OAuthClient.TokenExpired
      val () =
        case s4 of
            OAuth.OAuthClient.Refreshing _ => checkBool "FSM ->Refreshing" (true, true)
          | _ => checkBool "FSM Authenticated->Refreshing" (true, false)
      val () = checkBool "FSM TokenExpired triggers request" (true, r4 = SOME ())

      (* Refreshing --RefreshReceived--> Authenticated *)
      val refreshJson =
        "{\"access_token\":\"AT456\",\"token_type\":\"Bearer\"}"
      val (s5, r5) = OAuth.OAuthClient.step session s4
        (OAuth.OAuthClient.RefreshReceived
           (case Json.parseJson refreshJson of CharParsec.Ok j => j
                                              | _ => Json.JNull))
      val () =
        case s5 of
            OAuth.OAuthClient.Authenticated t =>
              checkString "FSM refreshed token" ("AT456", #accessToken t)
          | _ => checkBool "FSM Refreshing->Authenticated" (true, false)
      val () = checkBool "FSM RefreshReceived no request" (true, r5 = NONE)

      val () = section "mismatched state reset"

      (* CodeReceived with wrong state -> back to Idle, no request. *)
      val (sBad, rBad) = OAuth.OAuthClient.step session s1
        (OAuth.OAuthClient.CodeReceived ("thecode", "WRONGSTATE"))
      val () = checkBool "mismatched state -> Idle"
        (true, sBad = OAuth.OAuthClient.Idle)
      val () = checkBool "mismatched state no request" (true, rBad = NONE)

      val () = section "OAuthRequest builders"

      val exchangeReq = OAuth.OAuthRequest.tokenExchange
        { tokenEndpoint = "https://auth.example.com/token",
          clientId = "client-123",
          clientSecret = SOME "secret",
          redirectUri = "https://app.example.com/callback",
          code = "thecode",
          pkce = pkce2 }
      val () = checkString "exchange method" ("POST", #method exchangeReq)
      val () = checkString "exchange url"
        ("https://auth.example.com/token", #url exchangeReq)
      val () = checkBool "exchange body has grant_type"
        (true, String.isSubstring "grant_type=authorization_code" (#body exchangeReq))
      val () = checkBool "exchange body has code"
        (true, String.isSubstring "code=thecode" (#body exchangeReq))
      val () = checkBool "exchange body has code_verifier"
        (true, String.isSubstring "code_verifier=v" (#body exchangeReq))
      val () = checkBool "exchange body has client_secret"
        (true, String.isSubstring "client_secret=secret" (#body exchangeReq))

      val refreshReq = OAuth.OAuthRequest.refresh
        { tokenEndpoint = "https://auth.example.com/token",
          clientId = "client-123",
          clientSecret = NONE,
          refreshToken = "rt123" }
      val () = checkBool "refresh body has grant_type"
        (true, String.isSubstring "grant_type=refresh_token" (#body refreshReq))
      val () = checkBool "refresh body has refresh_token"
        (true, String.isSubstring "refresh_token=rt123" (#body refreshReq))
      val () = checkBool "refresh body no client_secret"
        (true, not (String.isSubstring "client_secret" (#body refreshReq)))

      val () = section "authorization URL: existing query, empty scope"

      fun urlFor (endpoint, scopes) = OAuth.OAuthUrl.authorizationUrl
        { endpoint = endpoint, clientId = "c", redirectUri = "r",
          scopes = scopes, state = "s", pkce = pkce2 }
      val tail = "&state=s&code_challenge=c&code_challenge_method=S256"
      val head = "response_type=code&client_id=c&redirect_uri=r"
      val () = checkString "endpoint without a query"
        ("https://as.example/authorize?" ^ head ^ "&scope=x+y" ^ tail,
         urlFor ("https://as.example/authorize", ["x", "y"]))
      val () = checkString "endpoint query is retained"
        ("https://as.example/authorize?tenant=a&" ^ head ^ "&scope=x" ^ tail,
         urlFor ("https://as.example/authorize?tenant=a", ["x"]))
      val () = checkString "endpoint ending in ?"
        ("https://as.example/authorize?" ^ head ^ "&scope=x" ^ tail,
         urlFor ("https://as.example/authorize?", ["x"]))
      val () = checkString "endpoint query ending in &"
        ("https://as.example/authorize?tenant=a&" ^ head ^ "&scope=x" ^ tail,
         urlFor ("https://as.example/authorize?tenant=a&", ["x"]))
      val () = checkString "no scopes, no scope parameter"
        ("https://as.example/authorize?" ^ head ^ tail,
         urlFor ("https://as.example/authorize", []))

      val () = section "expires_in range"

      fun expiry n =
        case OAuth.OAuthToken.fromJsonString
               ("{\"access_token\":\"a\",\"token_type\":\"Bearer\",\"expires_in\":" ^ n ^ "}") of
            SOME t => (case #expiresIn t of SOME e => Int.toString e | NONE => "NONE")
          | NONE => "no token"
      val () = checkString "expires_in 0" ("0", expiry "0")
      val () = checkString "expires_in 2^31-1" ("2147483647", expiry "2147483647")
      val () = checkString "expires_in 2^31" ("NONE", expiry "2147483648")
      val () = checkString "expires_in 3000000000" ("NONE", expiry "3000000000")
      val () = checkString "expires_in -1" ("NONE", expiry "-1")

      val () = section "refresh"

      fun json s = case Json.parseJson s of CharParsec.Ok j => j | _ => Json.JNull
      fun opt NONE = "NONE" | opt (SOME s) = s
      fun show st =
        case st of
            OAuth.OAuthClient.Authenticated t =>
              String.concatWith " "
                ["Authenticated", #accessToken t,
                 (case #expiresIn t of SOME e => Int.toString e | NONE => "NONE"),
                 opt (#refreshToken t), opt (#scope t)]
          | OAuth.OAuthClient.Failed m => "Failed " ^ m
          | _ => "other"
      fun refreshed s =
        show (#1 (OAuth.OAuthClient.step session s4
                    (OAuth.OAuthClient.RefreshReceived (json s))))
      val () = checkString "omitted refresh_token and scope are kept"
        ("Authenticated AT2 NONE RT123 read",
         refreshed "{\"access_token\":\"AT2\",\"token_type\":\"Bearer\"}")
      val () = checkString "returned refresh_token and scope replace the old ones"
        ("Authenticated AT2 60 RT2 write",
         refreshed "{\"access_token\":\"AT2\",\"token_type\":\"Bearer\",\"expires_in\":60,\"refresh_token\":\"RT2\",\"scope\":\"write\"}")

      val (s6, r6) = OAuth.OAuthClient.step session
        (OAuth.OAuthClient.Authenticated
           { accessToken = "AT123", tokenType = "Bearer", expiresIn = NONE,
             refreshToken = NONE, scope = NONE })
        OAuth.OAuthClient.TokenExpired
      val () = checkString "TokenExpired without a refresh token"
        ("Failed no refresh token", show s6)
      val () = checkBool "TokenExpired without a refresh token: no request"
        (true, r6 = NONE)

      val () = section "requestFor"

      val () = checkBool "Exchanging: the code exchange request"
        (true,
         OAuth.OAuthClient.requestFor session s2 =
           SOME (OAuth.OAuthRequest.tokenExchange
                   { tokenEndpoint = "https://auth.example.com/token",
                     clientId = "client-123", clientSecret = NONE,
                     redirectUri = "https://app.example.com/callback",
                     code = "thecode", pkce = pkce2 }))
      val () = checkBool "Refreshing: the refresh request"
        (true,
         OAuth.OAuthClient.requestFor session s4 =
           SOME (OAuth.OAuthRequest.refresh
                   { tokenEndpoint = "https://auth.example.com/token",
                     clientId = "client-123", clientSecret = NONE,
                     refreshToken = "RT123" }))
      val () = checkBool "no request in the other states"
        (true, List.all (fn st => OAuth.OAuthClient.requestFor session st = NONE)
                 [OAuth.OAuthClient.Idle, s1, s3, s5, s6])
    in
      ()
    end
end
