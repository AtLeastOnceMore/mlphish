"""
sign_model.py — ключи и подпись обновлений модели (ECDSA P-256 / SHA-256).

  python sign_model.py keygen  private.pem          # создаёт закрытый ключ, печатает JWK для update_config.json
  python sign_model.py sign    private.pem ../model/weights.json   # создаёт weights.json.sig (base64, r||s)

Закрытый ключ хранить вне репозитория. В расширение попадает только открытый JWK.
"""
import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def b64u(n: int) -> str:
    return base64.urlsafe_b64encode(n.to_bytes(32, "big")).rstrip(b"=").decode()


def main():
    if len(sys.argv) >= 3 and sys.argv[1] == "keygen":
        key = ec.generate_private_key(ec.SECP256R1())
        Path(sys.argv[2]).write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        nums = key.public_key().public_numbers()
        print(json.dumps({"kty": "EC", "crv": "P-256", "x": b64u(nums.x), "y": b64u(nums.y)}, indent=2))
    elif len(sys.argv) >= 4 and sys.argv[1] == "sign":
        key = serialization.load_pem_private_key(Path(sys.argv[2]).read_bytes(), None)
        data = Path(sys.argv[3]).read_bytes()
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
        sig = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode()
        out = Path(sys.argv[3] + ".sig")
        out.write_text(sig)
        print("подпись записана:", out)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
