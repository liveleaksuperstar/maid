"""Sign in with ChatGPT (chatgpt_login.py) and the OpenAI model over it. No network: OpenAI's token
endpoint, keys and API are fakes; the loopback callback is real, on 127.0.0.1."""

from __future__ import annotations

import json
import os
import stat
import time
import urllib.parse
import urllib.request
from types import SimpleNamespace as NS

import pytest

from maid import chatgpt_login as cg
from maid import cli, credentials
from maid.hosted import OpenAIModel
from maid.llm import ModelError, ModelUnavailable, usage_of

from test_hosted import CLAIMS, GOOD, MSGS, FakeOpenAI, StatusError, oa_reply


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("MAID_CONFIG_DIR", str(tmp_path / "cfg"))
    for v in credentials.ENV.values():
        monkeypatch.delenv(v, raising=False)
    monkeypatch.setattr(cg, "PORT", 0)  # any free port: tests may run side by side
    return tmp_path


TOKENS = {"access_token": "at-1", "refresh_token": "rt-1", "id_token": "idt", "token_type": "Bearer",
          "expires_in": 3600, "scope": cg.SCOPE}


def browser(reply):
    """A browser that follows the authorize URL to the loopback callback with reply(params)."""
    seen = {}

    def open_(url):
        q = {k: v[0] for k, v in urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).items()}
        seen.update(q)
        cb = q["redirect_uri"] + "?" + urllib.parse.urlencode(reply(q))
        urllib.request.urlopen(cb, timeout=5).read()
    return open_, seen


def fake_endpoints(monkeypatch, tokens=TOKENS):
    posts = []

    def post(url, form, timeout=30):
        posts.append((url, dict(form)))
        return dict(tokens)
    monkeypatch.setattr(cg, "_post_form", post)
    monkeypatch.setattr(cg, "verify_id_token", lambda t, cid, nonce: {"sub": "u1", "email": "h@example.org",
                                                                       "nonce": nonce})
    return posts


def test_first_sign_in_registers_then_reuses_the_issued_client(monkeypatch):
    posts = fake_endpoints(monkeypatch)
    open_, seen = browser(lambda q: {"code": "c1", "state": q["state"], "client_id": "oaiapp_x"})
    rec = cg.sign_in(open_browser=open_, timeout=10, say=lambda *_: None)
    assert seen["client_id"] == cg.DYNAMIC_CLIENT and seen["agent_name_hint"] == "maid"
    assert seen["code_challenge_method"] == "S256" and seen["resource"] == cg.RESOURCE
    assert seen["redirect_uri"].startswith("http://127.0.0.1:") and seen["redirect_uri"].endswith("/auth/callback")
    assert seen["ext_agent_host_id"].startswith("urn:uuid:")
    url, form = posts[0]
    assert url == cg.TOKEN_URL and form["client_id"] == "oaiapp_x" and form["code_verifier"]
    assert form["redirect_uri"] == seen["redirect_uri"]
    assert rec["account"]["email"] == "h@example.org" and rec["refresh_token"] == "rt-1"
    assert stat.S_IMODE(os.stat(credentials.path()).st_mode) == 0o600
    host = seen["ext_agent_host_id"]
    open2, seen2 = browser(lambda q: {"code": "c2", "state": q["state"]})
    cg.sign_in(open_browser=open2, timeout=10, say=lambda *_: None)
    assert seen2["client_id"] == "oaiapp_x" and "agent_name_hint" not in seen2
    assert seen2["ext_agent_host_id"] == host and seen2["id_token_hint"] == "idt"


@pytest.mark.parametrize("reply, why", [
    (lambda q: {"code": "c", "state": "forged", "client_id": "oaiapp_x"}, "state"),
    (lambda q: {"error": "access_denied", "state": q["state"]}, "declined"),
    (lambda q: {"code": "c", "state": q["state"]}, "registration"),
])
def test_bad_callbacks_save_nothing(monkeypatch, reply, why):
    posts = fake_endpoints(monkeypatch)
    open_, _ = browser(reply)
    with pytest.raises(cg.SignInError, match=why):
        cg.sign_in(open_browser=open_, timeout=3, say=lambda *_: None)
    assert posts == [] and cg.signed_in() is None


def test_a_grant_without_plan_use_is_refused(monkeypatch):
    fake_endpoints(monkeypatch, {**TOKENS, "scope": "openid email"})
    open_, _ = browser(lambda q: {"code": "c", "state": q["state"], "client_id": "oaiapp_x"})
    with pytest.raises(cg.SignInError, match="chatgpt.tokens.use.direct"):
        cg.sign_in(open_browser=open_, timeout=10, say=lambda *_: None)
    assert cg.signed_in() is None


def test_refresh_near_expiry_saves_the_rotated_token(monkeypatch):
    credentials.set_entry("openai", cg.ENTRY, {"client_id": "oaiapp_x", "access_token": "old", "refresh_token": "rt-1",
                                               "scope": cg.SCOPE, "expires_at": int(time.time()) + 30})
    posts = fake_endpoints(monkeypatch, {"access_token": "at-2", "refresh_token": "rt-2", "expires_in": 3600})
    assert cg.access_token() == "at-2"
    _, form = posts[0]
    assert form == {"grant_type": "refresh_token", "refresh_token": "rt-1", "client_id": "oaiapp_x",
                    "resource": cg.RESOURCE}
    rec = cg.signed_in()
    assert rec["refresh_token"] == "rt-2" and rec["scope"] == cg.SCOPE  # scope kept when the refresh omits it
    assert cg.access_token() == "at-2" and len(posts) == 1  # fresh now: no second refresh


def test_an_api_key_wins_over_the_sign_in(monkeypatch):
    monkeypatch.setattr(OpenAIModel, "_sdk", lambda self: NS(OpenAI=lambda **kw: NS(**kw)))  # no SDK needed
    credentials.set_entry("openai", cg.ENTRY, {"client_id": "c", "access_token": "at", "scope": cg.SCOPE,
                                               "expires_at": int(time.time()) + 3000})
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-000000000000")
    m = OpenAIModel()
    m.client()
    assert m.chatgpt is False
    monkeypatch.delenv("OPENAI_API_KEY")
    m = OpenAIModel()
    m.client()
    assert m.chatgpt is True


def _chatgpt_model(monkeypatch, replies):
    monkeypatch.setattr(cg, "access_token", lambda force_refresh=False: "at")
    fake = FakeOpenAI(replies)
    m = OpenAIModel(client=fake)
    m.chatgpt, m._token = True, "at"
    return m, fake


def stream(final):
    return iter([NS(type="response.created"), NS(type="response.output_text.delta"),
                 NS(type=f"response.{final.status if final.status != 'completed' else 'completed'}", response=final)])


def test_chatgpt_requests_stream_unstored_without_cap_and_cost_no_dollars(monkeypatch):
    m, fake = _chatgpt_model(monkeypatch, [stream(oa_reply())])
    assert m.act(MSGS, CLAIMS) == GOOD
    kw = fake.calls[0]
    assert kw["stream"] is True and kw["store"] is False and "max_output_tokens" not in kw
    assert kw["text"]["format"]["type"] == "json_schema"
    u = usage_of(m)["author"]
    assert u["plan_calls"] == 1 and "cost_usd" not in u


def test_schema_refused_falls_back_to_words_and_schemacheck(monkeypatch):
    err = StatusError(400)
    err.message = "Unsupported parameter: 'text.format'"
    fenced = NS(**{**vars(oa_reply()), "output": [NS(type="message", content=[
        NS(type="output_text", text="```json\n" + json.dumps(GOOD) + "\n```")])]})
    bad = NS(**{**vars(oa_reply()), "output": [NS(type="message", content=[
        NS(type="output_text", text='{"claims": [], "next": "maybe"}')])]})
    m, fake = _chatgpt_model(monkeypatch, [err, stream(fenced), stream(bad)])
    assert m.act(MSGS, CLAIMS) == GOOD
    assert "text" not in fake.calls[1] and '"next"' in fake.calls[1]["instructions"]
    assert m.plain is True
    with pytest.raises(ModelError, match="schema"):  # maid's own check still holds the line
        m.act(MSGS, CLAIMS)
    assert "text" not in fake.calls[2]


def test_plan_usage_limit_is_an_outage_not_a_bad_reply(monkeypatch):
    failed = NS(**{**vars(oa_reply()), "status": "failed",
                   "error": NS(code="subscription_sharing_usage_limit_exceeded")})
    m, _ = _chatgpt_model(monkeypatch, [iter([NS(type="response.failed", response=failed)])])
    with pytest.raises(ModelUnavailable, match="ChatGPT plan"):
        m.act(MSGS, CLAIMS)


def test_logout_revokes_and_keeps_the_host_id(monkeypatch, capsys):
    hid = cg.host_id()
    credentials.set_entry("openai", cg.ENTRY, {"client_id": "oaiapp_x", "access_token": "at", "refresh_token": "rt",
                                               "scope": cg.SCOPE, "expires_at": 0})
    credentials.set_entry("openai", "api_key", "sk-saved-00000000000")
    monkeypatch.setattr(cg, "_get_json", lambda url, timeout=30: {"revocation_endpoint": "https://auth/revoke"})
    posts = []
    monkeypatch.setattr(cg, "_post_form", lambda url, form, timeout=30: posts.append((url, form)) or {})
    assert cli.main(["--max-memory", "0", "logout", "openai", "--chatgpt"]) == 0
    assert posts == [("https://auth/revoke", {"token": "rt", "token_type_hint": "refresh_token",
                                              "client_id": "oaiapp_x"})]
    assert cg.signed_in() is None and credentials.get_entry("openai", "api_key")  # --chatgpt left the key
    assert cg.host_id() == hid
    assert "revoked" in capsys.readouterr().out


def test_id_token_is_checked_for_signature_audience_and_nonce(monkeypatch):
    jwt = pytest.importorskip("jwt")
    rsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    key, other = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    monkeypatch.setattr(cg, "_get_json", lambda url, timeout=30: {"jwks_uri": "https://auth/jwks"})
    monkeypatch.setattr(jwt, "PyJWKClient", lambda uri: NS(
        get_signing_key_from_jwt=lambda t: NS(key=key.public_key())))
    now = int(time.time())
    claims = {"iss": cg.ISSUER, "aud": "oaiapp_x", "sub": "u1", "iat": now, "exp": now + 600, "nonce": "n1"}
    good = jwt.encode(claims, key, algorithm="RS256")
    assert cg.verify_id_token(good, "oaiapp_x", "n1")["sub"] == "u1"
    with pytest.raises(cg.SignInError, match="nonce"):
        cg.verify_id_token(good, "oaiapp_x", "n2")
    with pytest.raises(cg.SignInError, match="did not verify"):
        cg.verify_id_token(good, "oaiapp_other", "n1")
    with pytest.raises(cg.SignInError, match="did not verify"):
        cg.verify_id_token(jwt.encode(claims, other, algorithm="RS256"), "oaiapp_x", "n1")
