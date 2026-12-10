"""Sign in with ChatGPT for `--provider openai` (`maid login openai --chatgpt`).

OpenAI documents this flow for open-source apps that run on the user's own machine
(developers.openai.com/siwc/token-sharing-open-source, a preview as of 2026-12-10). Requests then
draw on the user's ChatGPT plan instead of an API key's credit. What maid does, step by step:

1. A host id (urn:uuid, chosen once and kept in credentials.json) names this machine to OpenAI.
2. A loopback listener on http://127.0.0.1:<port>/auth/callback starts first (never "localhost").
3. The browser opens OpenAI's authorize page with PKCE (S256), a fresh state and nonce. The first
   sign-in registers maid with client_id=dynamic_agent_client; the callback carries the issued
   client id, which every later request uses instead.
4. The code is exchanged for access, refresh and ID tokens. The ID token is checked against OpenAI's
   published keys (issuer, audience, expiry, nonce), and the grant must include
   chatgpt.tokens.use.direct, or nothing is saved.
5. Tokens go into the same 0600 credentials file as API keys. An access token lasts about an hour:
   it is refreshed under a file lock before it runs out, and the rotated refresh token is saved
   every time. `maid logout openai` revokes the refresh token at OpenAI and deletes the record.

Inference then uses the Responses API with that access token; hosted.OpenAIModel adds what the flow
requires (stream=true, store=false, no max_output_tokens) and falls back to unconstrained text when
the flow refuses maid's strict JSON schema (maid's schemacheck still enforces it).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import json
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import webbrowser

from . import credentials

ISSUER = "https://auth.openai.com"
AUTHORIZE_URL = f"{ISSUER}/api/accounts/authorize"
TOKEN_URL = f"{ISSUER}/api/accounts/oauth/token"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
RESOURCE = "https://api.openai.com/v1"
SCOPE = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
NEEDED_SCOPE = "chatgpt.tokens.use.direct"
DYNAMIC_CLIENT = "dynamic_agent_client"
APP_NAME = "maid"
PORT = 1455
CALLBACK_PATH = "/auth/callback"
REFRESH_EARLY = 120  # seconds before expiry at which a token is renewed
ENTRY = "chatgpt"  # credentials.json: openai.chatgpt


class SignInError(Exception):
    pass


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def pkce_pair() -> tuple[str, str]:
    verifier = _b64url(secrets.token_bytes(48))
    return verifier, _b64url(hashlib.sha256(verifier.encode()).digest())


def host_id() -> str:
    """This machine's opaque id for OpenAI, chosen once (a UUIDv4, never an email or user id)."""
    hid = credentials.get_entry("openai", "chatgpt_host_id")
    if not hid:
        hid = f"urn:uuid:{uuid.uuid4()}"
        credentials.set_entry("openai", "chatgpt_host_id", hid)
    return hid


def authorize_url(redirect_uri: str, state: str, nonce: str, challenge: str, client_id: str | None,
                  id_token_hint: str | None = None) -> str:
    q = {"response_type": "code", "client_id": client_id or DYNAMIC_CLIENT, "redirect_uri": redirect_uri,
         "scope": SCOPE, "resource": RESOURCE, "state": state, "nonce": nonce,
         "code_challenge": challenge, "code_challenge_method": "S256", "ext_agent_host_id": host_id()}
    if not client_id:
        q["agent_name_hint"] = APP_NAME
    if id_token_hint:
        q["id_token_hint"] = id_token_hint
    return f"{AUTHORIZE_URL}?{urllib.parse.urlencode(q, quote_via=urllib.parse.quote)}"


def _post_form(url: str, form: dict, timeout: float = 30) -> dict:
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(), method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read() or b"{}")
        except ValueError:
            err = {}
        raise SignInError(f"OpenAI answered {e.code}: {err.get('error', '')} {err.get('error_description', '')}".strip()) from None
    except OSError as e:
        raise SignInError(f"could not reach {urllib.parse.urlsplit(url).netloc}: {e}") from None
    return json.loads(body or b"{}")


def _get_json(url: str, timeout: float = 30) -> dict:
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read())


def verify_id_token(id_token: str, client_id: str, nonce: str | None) -> dict:
    """The ID token's claims, after checking its signature against OpenAI's published keys."""
    try:
        import jwt  # PyJWT, in the openai and hosted extras
    except ImportError:
        raise SignInError("Sign in with ChatGPT needs PyJWT: pip install 'maid[openai]'") from None
    try:
        jwks = _get_json(DISCOVERY_URL)["jwks_uri"]
        key = jwt.PyJWKClient(jwks).get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(id_token, key, algorithms=["RS256", "ES256"], audience=client_id, issuer=ISSUER,
                            options={"require": ["exp", "iat", "sub"]}, leeway=60)
    except SignInError:
        raise
    except Exception as e:  # any failure to verify means the token is not used
        raise SignInError(f"OpenAI's ID token did not verify: {e}") from None
    if nonce is not None and claims.get("nonce") != nonce:
        raise SignInError("OpenAI's ID token has the wrong nonce; nothing saved")
    return claims


def _record(tokens: dict, client_id: str, claims: dict | None, old: dict | None = None) -> dict:
    granted = (tokens.get("scope") or (old or {}).get("scope") or "").split()
    if NEEDED_SCOPE not in granted:
        raise SignInError(f"the sign-in did not grant {NEEDED_SCOPE}, so maid may not use your ChatGPT plan")
    rec = dict(old or {})
    rec.update({"client_id": client_id, "access_token": tokens["access_token"], "scope": " ".join(granted),
                "expires_at": int(time.time()) + int(tokens.get("expires_in") or 3600)})
    if tokens.get("refresh_token"):
        rec["refresh_token"] = tokens["refresh_token"]
    if tokens.get("id_token"):
        rec["id_token"] = tokens["id_token"]
    if claims:
        rec["account"] = {"sub": claims.get("sub"), "email": claims.get("email")}
    return rec


class _Callback(http.server.BaseHTTPRequestHandler):
    result: dict = {}

    def do_GET(self):  # noqa: N802
        u = urllib.parse.urlsplit(self.path)
        if u.path != CALLBACK_PATH:
            self.send_error(404)
            return
        type(self).result.update({k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()})
        ok = "code" in type(self).result
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(("<p>maid: signed in. You can close this tab.</p>" if ok else
                          "<p>maid: sign-in did not finish. You can close this tab.</p>").encode())

    def log_message(self, *a):  # keep the code out of the terminal
        pass


def _listen():
    for port in (PORT, 0):
        try:
            handler = type("Cb", (_Callback,), {"result": {}})
            return http.server.HTTPServer(("127.0.0.1", port), handler)
        except OSError:
            continue
    raise SignInError("could not open a loopback port for the sign-in callback")


def sign_in(open_browser=webbrowser.open, timeout: float = 300, say=print) -> dict:
    """The browser flow; returns the saved record (tokens stay in the 0600 file)."""
    old = credentials.get_entry("openai", ENTRY) or {}
    client_id = old.get("client_id")
    srv = _listen()
    redirect_uri = f"http://127.0.0.1:{srv.server_address[1]}{CALLBACK_PATH}"
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    verifier, challenge = pkce_pair()
    url = authorize_url(redirect_uri, state, nonce, challenge, client_id, old.get("id_token"))
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        say("Continue with ChatGPT: approve maid in the browser window that opens. If none opens, visit:\n" + url)
        with contextlib.suppress(Exception):
            open_browser(url)
        deadline = time.time() + timeout
        res = srv.RequestHandlerClass.result
        while time.time() < deadline and not ("code" in res or "error" in res):
            time.sleep(0.2)
    finally:
        srv.shutdown()
        srv.server_close()
    if res.get("state") != state:
        raise SignInError("no valid sign-in arrived (timed out, or the state did not match); nothing saved")
    if "error" in res:
        raise SignInError(f"sign-in declined: {res['error']}")
    issued = res.get("client_id")
    if client_id and issued and issued != client_id:
        raise SignInError("OpenAI returned a different client id than maid registered; nothing saved")
    client_id = client_id or issued
    if not client_id:
        raise SignInError("registration did not finish (no client id came back); run `maid login openai --chatgpt` again")
    tokens = _post_form(TOKEN_URL, {"grant_type": "authorization_code", "client_id": client_id, "code": res["code"],
                                    "code_verifier": verifier, "redirect_uri": redirect_uri, "resource": RESOURCE})
    claims = verify_id_token(tokens["id_token"], client_id, nonce) if tokens.get("id_token") else None
    if claims is None:
        raise SignInError("OpenAI sent no ID token; nothing saved")
    rec = _record(tokens, client_id, claims)
    credentials.set_entry("openai", ENTRY, rec)
    return rec


def signed_in() -> dict | None:
    rec = credentials.get_entry("openai", ENTRY)
    return rec if isinstance(rec, dict) and rec.get("access_token") else None


def access_token(force_refresh: bool = False) -> str | None:
    """A current access token from the saved sign-in, refreshed first when it is near expiry; None
    when there is no sign-in. One refresher at a time, across processes (the file lock), and the
    record is read again under the lock, so a worker never spends a refresh token another just rotated."""
    rec = signed_in()
    if not rec:
        return None
    if not force_refresh and rec.get("expires_at", 0) - time.time() > REFRESH_EARLY:
        return rec["access_token"]
    with credentials.locked():
        rec = credentials.load().get("openai", {}).get(ENTRY) or {}
        if not force_refresh and rec.get("expires_at", 0) - time.time() > REFRESH_EARLY:
            return rec["access_token"]
        if not rec.get("refresh_token"):
            raise SignInError("the ChatGPT sign-in has expired: run `maid login openai --chatgpt` again")
        try:
            tokens = _post_form(TOKEN_URL, {"grant_type": "refresh_token", "refresh_token": rec["refresh_token"],
                                            "client_id": rec["client_id"], "resource": RESOURCE})
        except SignInError as e:
            raise SignInError(f"could not renew the ChatGPT sign-in ({e}); run `maid login openai --chatgpt` again") from None
        new = _record(tokens, rec["client_id"], None, rec)
        data = credentials.load()
        data.setdefault("openai", {})[ENTRY] = new
        credentials.save(data)  # already under the lock
        return new["access_token"]


def sign_out() -> str:
    """Revoke the refresh token at OpenAI (best effort) and delete the record. The host id stays."""
    rec = credentials.get_entry("openai", ENTRY)
    if not rec:
        return "no ChatGPT sign-in saved"
    msg = "ChatGPT sign-in removed"
    try:
        endpoint = _get_json(DISCOVERY_URL)["revocation_endpoint"]
        _post_form(endpoint, {"token": rec.get("refresh_token") or rec.get("access_token"),
                              "token_type_hint": "refresh_token" if rec.get("refresh_token") else "access_token",
                              "client_id": rec.get("client_id", "")})
        msg += " and revoked at OpenAI"
    except Exception as e:
        msg += f"; revoking it at OpenAI failed ({e}): remove maid under ChatGPT Settings to be sure"
    credentials.set_entry("openai", ENTRY, None)
    return msg


def status() -> str | None:
    rec = signed_in()
    if not rec:
        return None
    who = (rec.get("account") or {}).get("email") or "account"
    left = int(rec.get("expires_at", 0) - time.time())
    when = f"access token valid {left // 60} more min" if left > 0 else "access token expired (renews on next use)"
    return f"signed in with ChatGPT as {who} ({when}; uses your ChatGPT plan, not API credit)"
