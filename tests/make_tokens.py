"""Issue one good token and a set of defective ones, signed with a key made for this run only.

Stands in for the STS in tests/token_check.sh. The private key exists only in this process and is
never written anywhere, so the tokens can no longer be produced once it ends.

Usage:
    docker run --rm -i shop-inventory:dev python - ORDER_THUMBPRINT < tests/make_tokens.py

Prints JSON: {"jwks": <public key as JWKS>, "tokens": {<case>: <token>}}.
"""

import base64
import hashlib
import hmac
import json
import sys
import time

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ORDER = "spiffe://shop.test/order"
thumbprint = sys.argv[1]
sts_key = ec.generate_private_key(ec.SECP256R1())
other_key = ec.generate_private_key(ec.SECP256R1())
now = int(time.time())


def issue(key=sts_key, algorithm="ES256", token_type="at+jwt", **changes):
    """Issue the token for An through Order, with some claims changed. None removes a claim."""
    claims = {
        "iss": "https://sts.shop.test",
        "sub": "user:an",
        "aud": "spiffe://shop.test/inventory",
        "client_id": ORDER,
        "act": {"sub": ORDER},
        "scope": "inventory:read",
        "cnf": {"x5t#S256": thumbprint},
        "iat": now,
        "exp": now + 900,  # longer than the real 5 minutes, to outlast the whole test
        "jti": base64.b16encode(hashlib.sha256(repr(changes).encode()).digest()[:8]).decode(),
        **changes,
    }
    claims = {name: value for name, value in claims.items() if value is not None}
    return jwt.encode(claims, key, algorithm=algorithm, headers={"typ": token_type, "kid": "test-1"})


def encode(raw):
    """Encode bytes as an unpadded base64url part of a JWT."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def hs256_with_public_key():
    """Forge a token with HS256, using the public key as the shared secret (algorithm confusion)."""
    # Signed by hand, because PyJWT refuses to use a public key as an HMAC secret
    header = encode(json.dumps({"typ": "at+jwt", "kid": "test-1", "alg": "HS256"}).encode())
    signed = f"{header}.{issue().split('.')[1]}"
    secret = sts_key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return f"{signed}.{encode(hmac.new(secret, signed.encode(), hashlib.sha256).digest())}"


print(json.dumps({
    "jwks": {"keys": [{**jwt.algorithms.ECAlgorithm.to_jwk(sts_key.public_key(), as_dict=True), "kid": "test-1"}]},
    "tokens": {
        "an": issue(),
        "binh": issue(sub="user:binh"),
        "chi": issue(sub="user:chi"),
        "login-token": issue(key=other_key, token_type="JWT", iss="https://idp.shop.test", aud=ORDER, act=None, cnf=None),
        "alg-none": issue(key=None, algorithm="none"),
        "hs256-public-key": hs256_with_public_key(),
        "other-key": issue(key=other_key),
        "wrong-issuer": issue(iss="https://idp.shop.test"),
        "wrong-audience": issue(aud=ORDER),
        "expired": issue(iat=now - 400, exp=now - 100),
        "missing-scope": issue(scope="order:create"),
        "no-cnf": issue(cnf=None),
        "other-cnf": issue(cnf={"x5t#S256": encode(hashlib.sha256(b"another certificate").digest())}),
    },
}))
