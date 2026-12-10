"""Saved credentials for the hosted providers (`maid login`, `maid logout`).

Keys normally come from the environment (ANTHROPIC_API_KEY, OPENAI_API_KEY), and the environment
always wins. `maid login` can also save a key, so it need not be exported in every shell, in one
file only the user can read: $MAID_CONFIG_DIR/credentials.json, default ~/.config/maid/ (folder 0700,
file 0600, written atomically). Never in the repository, a run folder, a log or a report. A file
that others can read is refused, as ssh refuses a key with loose permissions.

Sign-in instead of a key:
- Anthropic: Anthropic's own CLI (`ant auth login`, a Claude Console account) stores a token that the
  official SDK finds by itself. You run that command (maid starts no other program) and maid never
  sees the token. Signing in
  with a Claude Free, Pro or Max subscription is not offered: Anthropic's terms do not allow third-party
  tools to use subscription sign-in.
- OpenAI: "Sign in with ChatGPT" (chatgpt_login.py), which OpenAI documents for open-source apps
  that run locally; requests then draw on the user's ChatGPT plan.
"""

from __future__ import annotations

import contextlib
import json
import os
import stat
import tempfile

ENV = {"anthropic": "ANTHROPIC_API_KEY", "openai": "OPENAI_API_KEY"}


class CredentialsError(Exception):
    pass


def config_dir() -> str:
    return os.environ.get("MAID_CONFIG_DIR") or os.path.join(
        os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "maid")


def path() -> str:
    return os.path.join(config_dir(), "credentials.json")


def load() -> dict:
    p = path()
    try:
        st = os.stat(p)
    except FileNotFoundError:
        return {}
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CredentialsError(f"{p} can be read by other users; maid will not use it. Fix it with: chmod 600 {p}")
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def save(data: dict) -> None:
    d = config_dir()
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".credentials-", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path())
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


@contextlib.contextmanager
def locked():
    """One writer at a time (a token refresh from two workers must not lose the newer refresh token)."""
    os.makedirs(config_dir(), mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(config_dir(), "credentials.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        except ImportError:
            pass
        yield
    finally:
        os.close(fd)


def api_key(provider: str) -> tuple[str | None, str]:
    """(key, where it came from): the environment first, then the saved file."""
    env = ENV.get(provider)
    if env and os.environ.get(env):
        return os.environ[env], f"${env}"
    try:
        k = load().get(provider, {}).get("api_key")
    except (CredentialsError, OSError, ValueError):
        return None, ""
    return (k, path()) if isinstance(k, str) and k else (None, "")


def set_entry(provider: str, key: str, value) -> None:
    with locked():
        data = load()
        entry = data.setdefault(provider, {})
        if value is None:
            entry.pop(key, None)
        else:
            entry[key] = value
        if not entry:
            data.pop(provider, None)
        save(data)


def get_entry(provider: str, key: str):
    try:
        return load().get(provider, {}).get(key)
    except (CredentialsError, OSError, ValueError):
        return None


def forget(provider: str) -> bool:
    with locked():
        data = load()
        had = data.pop(provider, None) is not None
        save(data)
    return had


def mask(key: str) -> str:
    return f"...{key[-4:]}" if len(key) > 12 else "(short key)"
