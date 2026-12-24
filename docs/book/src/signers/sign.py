"""Signs a tenant-guard v1 token."""
import base64
import hashlib
import hmac
import os
import sys
import time


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def tenant_token(tenant: str, key: bytes, ttl: int = 3600, actor: str = "") -> str:
    """`key` is the content of the key file, as bytes, without surrounding whitespace."""
    payload = ".".join(
        ["v1", _b64(tenant.encode()), _b64(actor.encode()), str(int(time.time()) + ttl), _b64(os.urandom(12))]
    )
    mac = hmac.new(key, payload.encode(), hashlib.sha256).digest()
    return payload + "." + _b64(mac)


if __name__ == "__main__":
    # python sign.py <tenant> <key file> [actor]
    with open(sys.argv[2], "rb") as f:
        key = f.read().strip()
    print(tenant_token(sys.argv[1], key, 3600, sys.argv[3] if len(sys.argv) > 3 else ""))
