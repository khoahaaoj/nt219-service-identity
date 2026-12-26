"""Read the caller's identity from the XFCC header written by Envoy (SANITIZE_SET)."""

import base64


def caller_from_xfcc(values: list[str]) -> tuple[str, str]:
    """Return (SPIFFE ID, x5t#S256). Reject any header that Envoy SANITIZE_SET would not produce."""
    if len(values) != 1 or "," in values[0]:
        raise ValueError(f"cần đúng một phần tử XFCC, nhận {values}")
    pairs = [part.partition("=") for part in values[0].split(";")]
    uris = [value for key, _, value in pairs if key == "URI"]
    hashes = [value for key, _, value in pairs if key == "Hash"]
    if len(uris) != 1 or len(hashes) != 1 or not uris[0].startswith("spiffe://shop.test/"):
        raise ValueError(f"XFCC thiếu URI hoặc Hash hợp lệ: {values[0]}")
    digest = bytes.fromhex(hashes[0])
    return uris[0], base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
