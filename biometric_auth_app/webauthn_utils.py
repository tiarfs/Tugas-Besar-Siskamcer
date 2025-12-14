import os, json, base64, hashlib
import cbor2
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key
from cryptography.exceptions import InvalidSignature

#akses APP
RP_ID = "localhost"
ORIGIN = "http://localhost:5000"


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode((s + pad).encode())

def random_challenge() -> str:
    return b64url_encode(os.urandom(32))


def make_registration_options(username, user_id, challenge):
    """
    Ini dikirim ke browser untuk navigator.credentials.create(...)
    """
    return {
        "publicKey": {
            "rp": {
                "name": "Biometric Demo",
                "id": RP_ID
            },
            "user": {
                # user.id di JS nanti akan diubah jadi ArrayBuffer
                "id": str(user_id),
                "name": username,
                "displayName": username
            },
            "challenge": challenge,
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7}  # ES256 (P-256 + SHA-256)
            ],
            "authenticatorSelection": {
                "residentKey": "preferred",
                "userVerification": "required"
            },
            "timeout": 60000,
            "attestation": "none"
        }
    }

def make_login_options(allowed_credentials, challenge):
    """
    Ini dikirim ke browser untuk navigator.credentials.get(...)
    allowed_credentials = [
      {"type": "public-key", "id": "<b64url credId>"},
      ...
    ]
    """
    return {
        "publicKey": {
            "challenge": challenge,
            "timeout": 60000,
            "rpId": RP_ID,
            "allowCredentials": allowed_credentials,
            "userVerification": "required"
        }
    }


# ------------------------------------------------------------------
# REGISTRATION VERIFICATION (saat user daftar)
# ------------------------------------------------------------------
def parse_registration(client_json, expected_challenge):
    """
    client_json = credential dari browser setelah navigator.credentials.create()

    Struktur minimal:
    {
      "id": "...",
      "rawId": "...",
      "type": "public-key",
      "response": {
        "attestationObject": "...",    # b64url
        "clientDataJSON": "..."        # b64url
      }
    }

    return:
        credId (bytes),
        pubkey_der (bytes, SubjectPublicKeyInfo),
        signCount (int)
    """
    # --- clientDataJSON ---
    clientDataJSON_b = b64url_decode(client_json["response"]["clientDataJSON"])
    clientData = json.loads(clientDataJSON_b.decode("utf-8"))

    # challenge check
    client_chal_b64 = clientData["challenge"]
    if client_chal_b64 != expected_challenge:
        raise ValueError("challenge mismatch")

    # origin check
    if clientData["origin"] != ORIGIN:
        raise ValueError("origin mismatch")

    # type check
    if clientData.get("type") != "webauthn.create":
        raise ValueError("wrong clientData type (expected webauthn.create)")

    # --- attestationObject (CBOR) ---
    att_obj = cbor2.loads(b64url_decode(client_json["response"]["attestationObject"]))
    authData = att_obj["authData"]

    # authData layout (WebAuthn spec):
    # rpIdHash[0:32], flags[32], signCount[33:37], then attestedCredentialData...
    rpIdHash = authData[0:32]
    flags = authData[32]
    signCount = int.from_bytes(authData[33:37], "big")

    # cek rpIdHash = SHA256(RP_ID)
    expected_rpidhash = hashlib.sha256(RP_ID.encode("utf-8")).digest()
    if rpIdHash != expected_rpidhash:
        raise ValueError("rpIdHash mismatch")

    # flags bit:
    # 0x01 = user present, 0x04 = user verified
    user_present = bool(flags & 0x01)
    user_verified = bool(flags & 0x04)
    if not (user_present and user_verified):
        raise ValueError("user not verified at registration")

    # parse attestedCredentialData
    idx = 37  # after rpIdHash(32) + flags(1) + signCount(4)
    idx += 16  # skip AAGUID (16 bytes)

    credIdLen = int.from_bytes(authData[idx:idx+2], "big")
    idx += 2

    credId = authData[idx:idx+credIdLen]
    idx += credIdLen

    # sisanya COSE key
    cose_key = cbor2.loads(authData[idx:])

    # kita anggap ES256 (alg -7), curve P-256
    # biasanya COSE EC2 key format:
    # { 1:2, 3:-7, -1:1, -2:x_bytes, -3:y_bytes }
    x_bytes = cose_key[-2]
    y_bytes = cose_key[-3]

    # bangun public key (P-256)
    pub_numbers = ec.EllipticCurvePublicNumbers(
        int.from_bytes(x_bytes, "big"),
        int.from_bytes(y_bytes, "big"),
        ec.SECP256R1()
    )
    pubkey = pub_numbers.public_key()

    # serialize ke DER (SubjectPublicKeyInfo), biar gampang simpan & load lagi
    pubkey_der = pubkey.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    return credId, pubkey_der, signCount


# ------------------------------------------------------------------
# LOGIN VERIFICATION (saat user login)
# ------------------------------------------------------------------
def verify_assertion(client_json, expected_challenge, pubkey_der):
    """
    client_json = credential dari browser setelah navigator.credentials.get()

    Contoh struktur:
    {
      "id": "...",
      "rawId": "...",
      "type": "public-key",
      "response": {
        "authenticatorData": "...",  # b64url
        "clientDataJSON": "...",     # b64url
        "signature": "...",          # b64url
        "userHandle": "..."
      }
    }

    Return:
      True jika signature valid dan origin/challenge cocok
      False kalau signature invalid
    """
    # --- clientDataJSON ---
    clientDataJSON_b = b64url_decode(client_json["response"]["clientDataJSON"])
    clientData = json.loads(clientDataJSON_b.decode("utf-8"))

    # challenge check
    if clientData["challenge"] != expected_challenge:
        raise ValueError("challenge mismatch")

    # origin check
    if clientData["origin"] != ORIGIN:
        raise ValueError("origin mismatch")

    # type check
    if clientData.get("type") != "webauthn.get":
        raise ValueError("wrong clientData type (expected webauthn.get)")

    # --- authenticatorData ---
    authenticatorData_b = b64url_decode(client_json["response"]["authenticatorData"])
    signature_b = b64url_decode(client_json["response"]["signature"])

    rpIdHash = authenticatorData_b[0:32]
    flags = authenticatorData_b[32]

    expected_rpidhash = hashlib.sha256(RP_ID.encode("utf-8")).digest()
    if rpIdHash != expected_rpidhash:
        raise ValueError("rpIdHash mismatch")

    user_present = bool(flags & 0x01)
    user_verified = bool(flags & 0x04)
    if not (user_present and user_verified):
        raise ValueError("user not verified at assertion")

    # data yang ditandatangani authenticator:
    # authenticatorData || SHA256(clientDataJSON)
    clientData_hash = hashlib.sha256(clientDataJSON_b).digest()
    signed_data = authenticatorData_b + clientData_hash

    # load public key yang kita simpan di DB waktu register
    pubkey = load_der_public_key(pubkey_der)

    try:
        pubkey.verify(
            signature_b,
            signed_data,
            ec.ECDSA(hashes.SHA256())
        )
        return True
    except InvalidSignature:
        return False
