"""Read the caller's identity from the X-Forwarded-Client-Cert (XFCC) header.

Envoy terminates mTLS and verifies the caller's certificate. With SANITIZE_SET it drops any
XFCC header sent from outside and writes its own. The app can trust the header only because
it listens on 127.0.0.1, where nothing but Envoy in the same pod can reach it.
"""

import base64


def caller_from_xfcc(values: list[str]) -> tuple[str, str]:
    """Extract the caller's SPIFFE ID and certificate hash.

    Args:
        values: Every XFCC header value of the request.

    Returns:
        A pair (SPIFFE ID, x5t#S256). The second value is the SHA-256 hash of the caller's
        certificate in unpadded base64url, the form a "cnf" claim uses (RFC 8705, section 3.1).

    Raises:
        ValueError: The header is missing, repeated, incomplete, or names another trust domain.
    """
    # A comma separates the hops of a proxy chain. Our Envoy always writes a single hop.
    if len(values) != 1 or "," in values[0]:
        raise ValueError(f"expected exactly one XFCC element, got {values}")
    pairs = [part.partition("=") for part in values[0].split(";")]
    uris = [value for key, _, value in pairs if key == "URI"]
    hashes = [value for key, _, value in pairs if key == "Hash"]
    # Exactly one of each. The trailing "/" stops names such as spiffe://shop.test.evil/order.
    if len(uris) != 1 or len(hashes) != 1 or not uris[0].startswith("spiffe://shop.test/"):
        raise ValueError(f"XFCC has no valid URI or Hash: {values[0]}")
    digest = bytes.fromhex(hashes[0])  # Envoy writes hex; invalid hex raises ValueError as well
    return uris[0], base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
