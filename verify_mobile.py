"""Verify request signatures on a private stdio pipe. No network or state."""
import base64
import json
import sys

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def verified(public, signature, message):
    key = serialization.load_der_public_key(base64.b64decode(public, validate=True))
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        return False
    key.verify(base64.b64decode(signature, validate=True), message.encode("ascii"),
               ec.ECDSA(hashes.SHA256()))
    return True


if __name__ == "__main__":
    for line in sys.stdin:
        request, public, signature, message = json.loads(line)
        try:
            ok = verified(public, signature, message)
        except (ValueError, TypeError, UnsupportedAlgorithm, InvalidSignature):
            ok = False
        print(request, int(ok), flush=True)
