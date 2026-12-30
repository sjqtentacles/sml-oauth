(* demo.sml - drives the sml-oauth PKCE + authorization-code flow end to
   end entirely in memory: FIXED bytes for PKCE (a real program must take
   fresh ones from the operating system, see the README), and hand-built JSON
   token responses standing in for the token endpoint. No network I/O. *)

structure O      = OAuth
structure Pkce   = O.OAuthPkce
structure Url    = O.OAuthUrl
structure Tok    = O.OAuthToken
structure Req    = O.OAuthRequest
structure Client = O.OAuthClient

fun optStr NONE = "NONE" | optStr (SOME s) = s
fun optInt NONE = "NONE" | optInt (SOME n) = Int.toString n

fun tokenStr (tok : Tok.token) =
  "{accessToken=" ^ #accessToken tok ^ ", tokenType=" ^ #tokenType tok
  ^ ", expiresIn=" ^ optInt (#expiresIn tok)
  ^ ", refreshToken=" ^ optStr (#refreshToken tok)
  ^ ", scope=" ^ optStr (#scope tok) ^ "}"

fun stateLabel Client.Idle              = "Idle"
  | stateLabel (Client.Authorizing _)   = "Authorizing"
  | stateLabel (Client.Exchanging _)    = "Exchanging"
  | stateLabel (Client.Authenticated t) = "Authenticated " ^ tokenStr t
  | stateLabel (Client.Refreshing t)    = "Refreshing " ^ tokenStr t
  | stateLabel (Client.Failed msg)      = "Failed " ^ msg

fun actLabel NONE = "-" | actLabel (SOME ()) = "request"

(* ---- PKCE (RFC 7636), from fixed demo bytes ---- *)
val () = print "PKCE (fixed demo bytes):\n"
val pkce = Pkce.generate "demo only: these are not random!"   (* 32 bytes *)
val () = print ("  verifier  = " ^ #verifier pkce ^ "\n")
val () = print ("  challenge = " ^ #challenge pkce ^ "\n")
val () = print ("  method    = " ^ #method pkce ^ "\n")
val () = print ("  Appendix B test vector matches: "
                ^ Bool.toString (Pkce.challengeFor Pkce.testVerifier = Pkce.testChallenge) ^ "\n")

(* ---- authorization URL ---- *)
val authUrl = Url.authorizationUrl
  { endpoint = "https://auth.example.com/authorize", clientId = "client-abc",
    redirectUri = "https://app.example.com/cb", scopes = ["openid", "profile"],
    state = "state-xyz", pkce = pkce }
val () = print ("\nAuthorization URL:\n  " ^ authUrl ^ "\n")

(* ---- token exchange request record ---- *)
val exchangeReq = Req.tokenExchange
  { tokenEndpoint = "https://auth.example.com/token", clientId = "client-abc",
    clientSecret = NONE, redirectUri = "https://app.example.com/cb",
    code = "auth-code-1", pkce = pkce }
val () = print ("\nToken exchange request:\n  " ^ #method exchangeReq ^ " " ^ #url exchangeReq
                ^ "\n  body = " ^ #body exchangeReq ^ "\n")

(* ---- client FSM: Idle -> Authorizing -> Exchanging -> Authenticated,
   driven by literal in-memory JSON token responses ---- *)
val session = { clientId = "client-abc", redirectUri = "https://app.example.com/cb",
                 tokenEndpoint = "https://auth.example.com/token", clientSecret = NONE }
val tokenJson =
  Json.JObj [ ("access_token", Json.JStr "at-001"), ("token_type", Json.JStr "Bearer"),
              ("expires_in", Json.JInt 3600), ("refresh_token", Json.JStr "rt-001"),
              ("scope", Json.JStr "openid profile") ]

val (s1, a1) = Client.step session Client.Idle (Client.StartAuth (pkce, "state-xyz"))
val (s2, a2) = Client.step session s1 (Client.CodeReceived ("auth-code-1", "state-xyz"))
val (s3, a3) = Client.step session s2 (Client.TokenReceived tokenJson)
val () = print "\nClient FSM:\n"
val () =
  List.app (fn (label, s, a) => print ("  " ^ label ^ ": " ^ stateLabel s ^ "  [" ^ actLabel a ^ "]\n"))
    [ ("StartAuth    ", s1, a1), ("CodeReceived ", s2, a2), ("TokenReceived", s3, a3) ]

(* ---- refresh cycle ---- *)
val (s4, a4) = Client.step session s3 Client.TokenExpired
val refreshJson =
  Json.JObj [ ("access_token", Json.JStr "at-002"), ("token_type", Json.JStr "Bearer"),
              ("expires_in", Json.JInt 1800) ]
val (s5, a5) = Client.step session s4 (Client.RefreshReceived refreshJson)
val () = print ("  TokenExpired  : " ^ stateLabel s4 ^ "  [" ^ actLabel a4 ^ "]\n")
val () = print ("  RefreshReceived: " ^ stateLabel s5 ^ "  [" ^ actLabel a5 ^ "]\n")

(* ---- security: a code with a mismatched state resets to Idle ---- *)
val (sBad, aBad) = Client.step session s1 (Client.CodeReceived ("auth-code-1", "wrong-state"))
val () = print ("\nMismatched-state CodeReceived resets to: " ^ stateLabel sBad
                ^ "  [" ^ actLabel aBad ^ "]\n")

(* ---- parsing a raw JSON token response string ---- *)
val () = print "\nfromJsonString on a raw response:\n  "
val () = print
  (case Tok.fromJsonString "{\"access_token\":\"at-999\",\"token_type\":\"Bearer\",\"expires_in\":60}" of
       NONE => "NONE"
     | SOME tok => tokenStr tok)
val () = print "\n"
