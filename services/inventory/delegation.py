"""Check of the delegation token that Order sends when it acts for a user.

The STS issues the token as a JWT access token (RFC 9068) signed with ES256. It says "this user,
through this service, may do this at Inventory": "sub" is the user, "act.sub" the calling service
(RFC 8693, section 4.1) and "cnf" the hash of the only certificate it may be used with (RFC 8705,
section 3.1).

Any failed check rejects the request. The service never falls back to the caller's own rights.
"""

import hmac

import jwt

ISSUER = "https://sts.shop.test"
AUDIENCE = "spiffe://shop.test/inventory"
SCOPE = "inventory:read"
# Both spellings are valid for this header (RFC 9068, section 4)
TOKEN_TYPES = ("at+jwt", "application/at+jwt")
# Claims every JWT access token must carry (RFC 9068, section 2.2)
REQUIRED_CLAIMS = ["iss", "exp", "aud", "sub", "client_id", "iat", "jti"]
LEEWAY_SECONDS = 5  # tolerated clock difference between two nodes


class InvalidToken(Exception):
    """The token failed a check. The message names the check and never contains the token."""


def load_keys(path: str) -> jwt.PyJWKSet:
    """Load the public keys of the STS.

    Args:
        path: File holding the STS's JWKS document.

    Returns:
        The key set, looked up by "kid".

    Raises:
        OSError: The file cannot be read.
        ValueError: The file is not JSON.
        jwt.PyJWTError: The document holds no usable key.
    """
    # shortcut: read once at startup, restart the pod when the STS changes its key
    with open(path, encoding="utf-8") as file:
        return jwt.PyJWKSet.from_json(file.read())


def verify_delegated_token(
    authorization: list[str], caller: str, thumbprint: str, keys: jwt.PyJWKSet, bind_certificate: bool
) -> dict:
    """Verify a delegation token against the mTLS connection it arrived on.

    Args:
        authorization: Every Authorization header value of the request.
        caller: SPIFFE ID of the calling service, taken from its verified certificate.
        thumbprint: x5t#S256 of that certificate.
        keys: Public keys of the STS.
        bind_certificate: Whether "cnf" must match the certificate. False only in "bearer" mode.

    Returns:
        The fields OPA needs about the user: "subject" and "scope".

    Raises:
        InvalidToken: The token is missing or failed a check.
    """
    if len(authorization) != 1:
        raise InvalidToken("MissingToken")
    scheme, _, token = authorization[0].partition(" ")
    if scheme.lower() != "bearer":
        raise InvalidToken("MissingToken")

    try:
        header = jwt.get_unverified_header(token)
        # The type keeps other JWTs, such as the user's login token, from being used as access tokens
        token_type = header.get("typ")
        if not isinstance(token_type, str) or token_type.lower() not in TOKEN_TYPES:
            raise InvalidToken("WrongType")
        if "kid" not in header:
            raise InvalidToken("UnknownKey")
        claims = jwt.decode(
            token,
            keys[header["kid"]],
            algorithms=["ES256"],  # fixed here, never taken from the token: stops "none" and HS256
            issuer=ISSUER,
            audience=AUDIENCE,
            leeway=LEEWAY_SECONDS,
            options={"require": REQUIRED_CLAIMS},
        )
    except KeyError as error:
        raise InvalidToken("UnknownKey") from error
    except jwt.PyJWTError as error:
        raise InvalidToken(type(error).__name__) from error

    scope = claims.get("scope")
    if not isinstance(scope, str) or SCOPE not in scope.split(" "):
        raise InvalidToken("MissingScope")

    # The service named in the token must be the one on this connection: stops Billing from using Order's token
    actor = claims.get("act")
    if not isinstance(actor, dict) or actor.get("sub") != caller or claims["client_id"] != caller:
        raise InvalidToken("ActorMismatch")

    # And with this exact certificate: stops a stolen token even if the thief also has Order's SPIFFE ID
    if bind_certificate:
        confirmation = claims.get("cnf")
        bound_to = confirmation.get("x5t#S256") if isinstance(confirmation, dict) else None
        if not isinstance(bound_to, str) or not hmac.compare_digest(bound_to.encode(errors="replace"), thumbprint.encode()):
            raise InvalidToken("CertificateMismatch")

    return {"subject": claims["sub"], "scope": scope}
