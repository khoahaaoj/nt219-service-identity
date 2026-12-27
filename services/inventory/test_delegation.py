"""Tests for the delegation token check. All signing keys are generated at run time and never stored."""

import base64
import hashlib
import hmac
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from delegation import InvalidToken, load_keys, verify_delegated_token

ORDER = "spiffe://shop.test/order"
BILLING = "spiffe://shop.test/billing"
THUMBPRINT = "A" * 43
STS_KEY = ec.generate_private_key(ec.SECP256R1())
OTHER_KEY = ec.generate_private_key(ec.SECP256R1())


def jwks(kid="sts-1"):
    """Return the JWKS document the STS would publish for its key."""
    return {"keys": [{**jwt.algorithms.ECAlgorithm.to_jwk(STS_KEY.public_key(), as_dict=True), "kid": kid}]}


KEYS = jwt.PyJWKSet.from_dict(jwks())


def make_token(key=STS_KEY, algorithm="ES256", headers=None, **changes):
    """Issue the token the STS would give Order for An, with some claims changed. None removes a claim."""
    now = int(time.time())
    claims = {
        "iss": "https://sts.shop.test",
        "sub": "user:an",
        "aud": "spiffe://shop.test/inventory",
        "client_id": ORDER,
        "act": {"sub": ORDER},
        "scope": "inventory:read",
        "cnf": {"x5t#S256": THUMBPRINT},
        "iat": now,
        "exp": now + 300,
        "jti": "t1",
        **changes,
    }
    claims = {name: value for name, value in claims.items() if value is not None}
    headers = {"typ": "at+jwt", "kid": "sts-1", **(headers or {})}
    if headers["kid"] is None:
        del headers["kid"]
    return jwt.encode(claims, key, algorithm=algorithm, headers=headers)


def verify(token, caller=ORDER, thumbprint=THUMBPRINT, bind_certificate=True):
    """Verify a token as if it arrived on Order's connection, unless told otherwise."""
    return verify_delegated_token([f"Bearer {token}"], caller, thumbprint, KEYS, bind_certificate)


def encode(value):
    """Encode JSON as an unpadded base64url part of a JWT."""
    return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()


def hs256_with_public_key():
    """Forge a token with HS256, using the STS's public key as the shared secret (algorithm confusion)."""
    # Signed by hand, because PyJWT refuses to use a public key as an HMAC secret
    body = make_token().split(".")[1]
    signed = f"{encode({'typ': 'at+jwt', 'kid': 'sts-1', 'alg': 'HS256'})}.{body}"
    secret = STS_KEY.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    tag = hmac.new(secret, signed.encode(), hashlib.sha256).digest()
    return f"{signed}.{base64.urlsafe_b64encode(tag).rstrip(b'=').decode()}"


def swapped_subject():
    """Take a genuine token and change its user, keeping the old signature."""
    head, _, signature = make_token().split(".")
    body = make_token(sub="user:binh").split(".")[1]
    return f"{head}.{body}.{signature}"


@pytest.mark.parametrize("token_type", ["at+jwt", "AT+JWT", "application/at+jwt"])
@pytest.mark.parametrize("bind_certificate", [True, False])
def test_valid_token(token_type, bind_certificate):
    """A genuine token gives exactly the two fields OPA needs."""
    token = make_token(headers={"typ": token_type}, scope="other inventory:read")
    assert verify(token, bind_certificate=bind_certificate) == {"subject": "user:an", "scope": "other inventory:read"}


@pytest.mark.parametrize("bind_certificate", [True, False])
@pytest.mark.parametrize("token, error", [
    (make_token(headers={"typ": "JWT"}), "WrongType"),
    (make_token(headers={"typ": None}), "WrongType"),
    (make_token(headers={"kid": "other"}), "UnknownKey"),
    (make_token(headers={"kid": None}), "UnknownKey"),
    (make_token(key=None, algorithm="none"), "InvalidAlgorithmError"),
    (hs256_with_public_key(), "InvalidAlgorithmError"),
    (make_token(key=OTHER_KEY), "InvalidSignatureError"),
    (swapped_subject(), "InvalidSignatureError"),
    (make_token(iss="https://idp.shop.test"), "InvalidIssuerError"),
    (make_token(aud=ORDER), "InvalidAudienceError"),
    (make_token(exp=int(time.time()) - 60), "ExpiredSignatureError"),
    (make_token(iat=int(time.time()) + 600), "ImmatureSignatureError"),
    (make_token(exp=None), "MissingRequiredClaimError"),
    (make_token(sub=None), "MissingRequiredClaimError"),
    (make_token(client_id=None), "MissingRequiredClaimError"),
    (make_token(scope=None), "MissingScope"),
    (make_token(scope="order:create"), "MissingScope"),
    (make_token(scope="inventory:readall"), "MissingScope"),
    (make_token(scope=["inventory:read"]), "MissingScope"),
    (make_token(act=None), "ActorMismatch"),
    (make_token(act=ORDER), "ActorMismatch"),
    (make_token(act={"sub": BILLING}), "ActorMismatch"),
    (make_token(client_id=BILLING), "ActorMismatch"),
    ("", "DecodeError"),
    ("not.a.token", "DecodeError"),
])
def test_invalid_token(token, error, bind_certificate):
    """Each defect is rejected by the check meant for it, in both token modes."""
    with pytest.raises(InvalidToken, match=f"^{error}$"):
        verify(token, bind_certificate=bind_certificate)


def test_token_of_another_service():
    """Billing cannot use the token issued to Order, even without certificate binding."""
    with pytest.raises(InvalidToken, match="ActorMismatch"):
        verify(make_token(), caller=BILLING, bind_certificate=False)


@pytest.mark.parametrize("cnf", [
    None, {}, "A" * 43, {"x5t#S256": None}, {"x5t#S256": ""}, {"x5t#S256": "B" * 43}, {"x5t#S256": "é"}, {"x5t#S256": "\ud800"},
])
def test_certificate_binding(cnf):
    """A token without the caller's certificate hash is rejected in "cnf" mode only."""
    token = make_token(cnf=cnf)
    with pytest.raises(InvalidToken, match="CertificateMismatch"):
        verify(token)
    assert verify(token, bind_certificate=False)["subject"] == "user:an"


@pytest.mark.parametrize("headers", [[], [""], ["Bearer"], ["Basic YW46eA=="], [f"Bearer {make_token()}"] * 2])
def test_missing_or_repeated_header(headers):
    """Anything but one bearer token is rejected."""
    with pytest.raises(InvalidToken):
        verify_delegated_token(headers, ORDER, THUMBPRINT, KEYS, True)


def test_deeply_nested_json_is_rejected():
    """A header nested deeply enough to exhaust the parser, or our own check, is an invalid token, not a crash."""
    for depth in (5000, 45000):
        header = b'{"typ":' + b"[" * depth + b"]" * depth + b"}"
        with pytest.raises(InvalidToken):
            verify(f"{base64.urlsafe_b64encode(header).rstrip(b'=').decode()}.e30.AA")


def test_only_es256_even_if_the_sts_publishes_another_key():
    """A key of another type in the JWKS must not open the door to its algorithm."""
    secret = b"s" * 32
    shared = {"kty": "oct", "kid": "shared", "k": base64.urlsafe_b64encode(secret).rstrip(b"=").decode()}
    keys = jwt.PyJWKSet.from_dict({"keys": [*jwks()["keys"], shared]})
    token = make_token(key=secret, algorithm="HS256", headers={"kid": "shared"})
    with pytest.raises(InvalidToken, match="InvalidAlgorithmError"):
        verify_delegated_token([f"Bearer {token}"], ORDER, THUMBPRINT, keys, True)


def test_load_keys(tmp_path):
    """Keys come from the JWKS file; a missing, broken or empty file is an error."""
    path = tmp_path / "jwks.json"
    with pytest.raises(OSError):
        load_keys(str(path))
    for content in ("{oops", '{"keys": []}', "{}"):
        path.write_text(content)
        with pytest.raises((ValueError, jwt.PyJWTError)):
            load_keys(str(path))
    path.write_text(json.dumps(jwks()))
    assert load_keys(str(path))["sts-1"].algorithm_name == "ES256"
