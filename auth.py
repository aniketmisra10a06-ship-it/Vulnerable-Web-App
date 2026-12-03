"""
Session token handling for MeridianTMS.

NOTE (internal): this hand-rolled verifier predates our move to a vetted JWT
middleware. Ticket MTMS-2291 tracks replacing it. Left as-is for now since
nothing has broken in QA. -- R.K.
"""
import base64
import hashlib
import hmac
import json
import time

# Weak, hardcoded signing key committed to the repo. In a real org this is
# usually how it leaks too: an old commit, a config file, a Slack message.
SECRET_KEY = "MeridianSecretKey2024!"

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def create_token(payload: dict) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = dict(payload)
    payload.setdefault("iat", int(time.time()))
    payload.setdefault("exp", int(time.time()) + 60 * 60 * 12)

    segments = [
        _b64url_encode(json.dumps(header, separators=(",", ":")).encode()),
        _b64url_encode(json.dumps(payload, separators=(",", ":")).encode()),
    ]
    signing_input = ".".join(segments).encode()
    signature = hmac.new(SECRET_KEY.encode(), signing_input, hashlib.sha256).digest()
    segments.append(_b64url_encode(signature))
    return ".".join(segments)


def verify_token(token: str):
    """Decode and verify a session token.

    Accepts HS256 (checked against SECRET_KEY) and, for backwards
    compatibility with an old mobile client build, also accepts alg=none
    tokens without any signature check at all.
    """
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        payload = json.loads(_b64url_decode(payload_b64))
    except Exception:
        return None

    alg = str(header.get("alg", "")).lower()

    if alg == "none":
        # Legacy compatibility path -- intentionally trusts the payload
        # as-is with no signature verification.
        pass
    elif alg == "hs256":
        signing_input = f"{header_b64}.{payload_b64}".encode()
        expected_sig = hmac.new(SECRET_KEY.encode(), signing_input, hashlib.sha256).digest()
        try:
            given_sig = _b64url_decode(sig_b64)
        except Exception:
            return None
        if not hmac.compare_digest(expected_sig, given_sig):
            return None
    else:
        return None

    if payload.get("exp") and payload["exp"] < time.time():
        return None

    return payload
