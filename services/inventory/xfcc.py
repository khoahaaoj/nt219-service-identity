"""Đọc danh tính bên gọi từ header XFCC do Envoy ghi (SANITIZE_SET)."""

import base64


def caller_from_xfcc(values: list[str]) -> tuple[str, str]:
    """Trả (SPIFFE ID, x5t#S256). Header khác dạng Envoy SANITIZE_SET thì từ chối."""
    if len(values) != 1 or "," in values[0]:
        raise ValueError(f"cần đúng một phần tử XFCC, nhận {values}")
    pairs = [part.partition("=") for part in values[0].split(";")]
    uris = [value for key, _, value in pairs if key == "URI"]
    hashes = [value for key, _, value in pairs if key == "Hash"]
    if len(uris) != 1 or len(hashes) != 1 or not uris[0].startswith("spiffe://shop.test/"):
        raise ValueError(f"XFCC thiếu URI hoặc Hash hợp lệ: {values[0]}")
    digest = bytes.fromhex(hashes[0])
    return uris[0], base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
