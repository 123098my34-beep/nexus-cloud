"""
Nexus Engine: Native Cryptographic Authentication & Token Vault
Multi-tenant authentication with Passkeys (WebAuthn), API Key vault,
cryptographic JWTs, and instant tenant-wide session revocation.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519


# ---------------------------------------------------------------------------
# Base64URL Encoding / Decoding Utilities
# ---------------------------------------------------------------------------

def b64url_encode(data: bytes) -> str:
    """Encode bytes into base64url string without trailing padding."""
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def b64url_decode(data: str) -> bytes:
    """Decode base64url string handling missing padding."""
    rem = len(data) % 4
    if rem > 0:
        data += '=' * (4 - rem)
    return base64.urlsafe_b64decode(data.encode('ascii'))


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    organization_name: str
    is_active: bool = True


@dataclasses.dataclass
class Session:
    session_id: str
    user_id: str
    tenant_id: str
    created_at: float
    expires_at: float
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    revoked_at: Optional[float] = None
    metadata: Dict[str, Any] = dataclasses.field(default_factory=dict)

    @property
    def is_active(self) -> bool:
        now = time.time()
        return (self.revoked_at is None) and (now < self.expires_at)


@dataclasses.dataclass
class ApiKeyRecord:
    key_id: str
    tenant_id: str
    name: str
    hashed_secret: bytes
    salt: bytes
    scopes: Set[str]
    created_at: float
    expires_at: Optional[float] = None
    revoked_at: Optional[float] = None

    @property
    def is_active(self) -> bool:
        now = time.time()
        if self.revoked_at is not None:
            return False
        if self.expires_at is not None and now >= self.expires_at:
            return False
        return True


@dataclasses.dataclass
class PasskeyCredential:
    credential_id: str
    user_id: str
    tenant_id: str
    public_key_pem: bytes
    algorithm: str  # "ES256" or "EdDSA"
    sign_count: int = 0
    created_at: float = dataclasses.field(default_factory=time.time)


# ---------------------------------------------------------------------------
# Session Manager with Instant Tenant-Wide Revocation
# ---------------------------------------------------------------------------

class SessionManager:
    """
    Manages active user sessions with O(1) single-session, user-wide,
    and instant tenant-wide revocation barriers.
    """

    def __init__(self) -> None:
        self._sessions: Dict[str, Session] = {}
        self._user_sessions: Dict[str, Set[str]] = {}
        self._tenant_sessions: Dict[str, Set[str]] = {}
        # Tenant revocation timestamp cutoff: any token/session created prior is invalid
        self._tenant_revocation_cutoffs: Dict[str, float] = {}

    def create_session(
        self,
        user_id: str,
        tenant_id: str,
        ttl_seconds: int = 86400,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Session:
        session_id = f"sess_{secrets.token_urlsafe(32)}"
        now = time.time()
        session = Session(
            session_id=session_id,
            user_id=user_id,
            tenant_id=tenant_id,
            created_at=now,
            expires_at=now + ttl_seconds,
            ip_address=ip_address,
            user_agent=user_agent,
            metadata=metadata or {},
        )
        self._sessions[session_id] = session

        user_key = f"{tenant_id}:{user_id}"
        self._user_sessions.setdefault(user_key, set()).add(session_id)
        self._tenant_sessions.setdefault(tenant_id, set()).add(session_id)
        return session

    def get_session(self, session_id: str) -> Optional[Session]:
        return self._sessions.get(session_id)

    def validate_session(self, session_id: str, token_issued_at: Optional[float] = None) -> bool:
        session = self._sessions.get(session_id)
        if not session or not session.is_active:
            return False

        # Check tenant-level global revocation barrier
        cutoff = self._tenant_revocation_cutoffs.get(session.tenant_id)
        if cutoff is not None:
            if session.created_at < cutoff:
                return False
            if token_issued_at is not None and token_issued_at < cutoff:
                return False

        return True

    def revoke_session(self, session_id: str) -> bool:
        session = self._sessions.get(session_id)
        if not session or session.revoked_at is not None:
            return False
        session.revoked_at = time.time()
        return True

    def revoke_all_user_sessions(self, user_id: str, tenant_id: str) -> int:
        user_key = f"{tenant_id}:{user_id}"
        session_ids = self._user_sessions.get(user_key, set())
        revoked_count = 0
        now = time.time()
        for sid in list(session_ids):
            sess = self._sessions.get(sid)
            if sess and sess.revoked_at is None:
                sess.revoked_at = now
                revoked_count += 1
        return revoked_count

    def revoke_all_tenant_sessions(self, tenant_id: str) -> int:
        """
        Instant tenant-wide revocation barrier.
        Applies a timestamp cutoff that immediately invalidates all
        existing JWTs and sessions belonging to the tenant.
        """
        now = time.time()
        self._tenant_revocation_cutoffs[tenant_id] = now
        session_ids = self._tenant_sessions.get(tenant_id, set())
        revoked_count = 0
        for sid in list(session_ids):
            sess = self._sessions.get(sid)
            if sess and sess.revoked_at is None:
                sess.revoked_at = now
                revoked_count += 1
        return revoked_count

    def get_tenant_revocation_cutoff(self, tenant_id: str) -> Optional[float]:
        return self._tenant_revocation_cutoffs.get(tenant_id)


# ---------------------------------------------------------------------------
# Cryptographic JWT & Token Vault
# ---------------------------------------------------------------------------

class JwtVault:
    """
    Cryptographic Token Vault supporting HMAC-SHA256 (HS256).
    Enforces multi-tenant scoping, issuer, audience, role/permissions,
    and session validation hooks with clock drift leeway.
    """

    def __init__(
        self,
        secret_key: bytes,
        issuer: str = "nexus.engine.auth",
        audience: str = "nexus.api",
        session_manager: Optional[SessionManager] = None,
    ) -> None:
        if len(secret_key) < 32:
            raise ValueError("Secret key must be at least 32 bytes (256 bits) for cryptographic security")
        self.secret_key = secret_key
        self.issuer = issuer
        self.audience = audience
        self.session_manager = session_manager

    def mint_token(
        self,
        user_id: str,
        tenant_id: str,
        role: str = "member",
        permissions: Optional[List[str]] = None,
        session_id: Optional[str] = None,
        ttl_seconds: int = 3600,
        custom_claims: Optional[Dict[str, Any]] = None,
    ) -> str:
        now = time.time()
        header = {
            "alg": "HS256",
            "typ": "JWT"
        }
        payload: Dict[str, Any] = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": user_id,
            "tid": tenant_id,
            "role": role,
            "permissions": permissions or [],
            "iat": now,
            "nbf": now,
            "exp": now + ttl_seconds,
            "jti": secrets.token_hex(16),
        }
        if session_id:
            payload["sid"] = session_id
        if custom_claims:
            for k, v in custom_claims.items():
                if k not in payload:
                    payload[k] = v

        header_b64 = b64url_encode(json.dumps(header, separators=(',', ':')).encode('utf-8'))
        payload_b64 = b64url_encode(json.dumps(payload, separators=(',', ':')).encode('utf-8'))
        signing_input = f"{header_b64}.{payload_b64}".encode('ascii')

        signature = hmac.new(self.secret_key, signing_input, hashlib.sha256).digest()
        signature_b64 = b64url_encode(signature)

        return f"{header_b64}.{payload_b64}.{signature_b64}"

    def verify_token(
        self,
        token: str,
        expected_tenant_id: Optional[str] = None,
        required_role: Optional[str] = None,
        required_permissions: Optional[List[str]] = None,
        leeway_seconds: int = 5,
    ) -> Dict[str, Any]:
        parts = token.split('.')
        if len(parts) != 3:
            raise ValueError("Malformed JWT: invalid segment count")

        header_b64, payload_b64, signature_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode('ascii')

        # 1. Verify Signature with constant-time comparison
        expected_sig = hmac.new(self.secret_key, signing_input, hashlib.sha256).digest()
        try:
            actual_sig = b64url_decode(signature_b64)
        except Exception:
            raise ValueError("Malformed signature encoding")

        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid cryptographic token signature")

        # 2. Parse Payload & Header
        try:
            header = json.loads(b64url_decode(header_b64).decode('utf-8'))
            payload = json.loads(b64url_decode(payload_b64).decode('utf-8'))
        except Exception as e:
            raise ValueError(f"Malformed token content: {e}")

        if header.get("alg") != "HS256":
            raise ValueError(f"Unsupported algorithm: {header.get('alg')}")

        now = time.time()

        # 3. Standard Claims Validation
        if payload.get("iss") != self.issuer:
            raise ValueError(f"Token issuer mismatch: expected '{self.issuer}', got '{payload.get('iss')}'")

        if payload.get("aud") != self.audience:
            raise ValueError(f"Token audience mismatch: expected '{self.audience}', got '{payload.get('aud')}'")

        exp = payload.get("exp")
        if exp is None or now > (float(exp) + leeway_seconds):
            raise ValueError("Token has expired")

        nbf = payload.get("nbf")
        if nbf is not None and now < (float(nbf) - leeway_seconds):
            raise ValueError("Token is not active yet (nbf violation)")

        # 4. Multi-Tenant Scoping Isolation
        tid = payload.get("tid")
        if not tid:
            raise ValueError("Missing tenant context in token claims")

        if expected_tenant_id and tid != expected_tenant_id:
            raise ValueError(f"Unauthorized tenant boundary: token tenant '{tid}' does not match expected '{expected_tenant_id}'")

        # 5. Session & Instant Tenant Revocation Checks
        if self.session_manager:
            cutoff = self.session_manager.get_tenant_revocation_cutoff(tid)
            iat = float(payload.get("iat", 0))
            if cutoff is not None and iat < cutoff:
                raise ValueError("Token revoked via tenant-wide security cutoff")

            sid = payload.get("sid")
            if sid:
                if not self.session_manager.validate_session(sid, token_issued_at=iat):
                    raise ValueError("Associated session has been revoked or expired")

        # 6. RBAC Role & Permissions Checks
        if required_role:
            role = payload.get("role", "")
            if role != required_role and role != "admin":
                raise ValueError(f"Insufficient role: required '{required_role}', got '{role}'")

        if required_permissions:
            token_perms = set(payload.get("permissions", []))
            for perm in required_permissions:
                if perm not in token_perms and "*" not in token_perms:
                    raise ValueError(f"Missing required permission: '{perm}'")

        return payload


# ---------------------------------------------------------------------------
# API Key Vault with Salted Hashes & Timing-Safe Verification
# ---------------------------------------------------------------------------

class ApiKeyVault:
    """
    Secure API Key management engine.
    Keys are generated with entropy prefixes (`nx_live_<id>_<secret>`),
    stored using PBKDF2-HMAC-SHA256 salted hashes, and verified
    using constant-time comparison.
    """

    def __init__(self, key_prefix: str = "nx") -> None:
        self.key_prefix = key_prefix
        self._keys_by_id: Dict[str, ApiKeyRecord] = {}

    def generate_api_key(
        self,
        tenant_id: str,
        name: str,
        scopes: Optional[Set[str]] = None,
        ttl_seconds: Optional[int] = None,
    ) -> Tuple[str, ApiKeyRecord]:
        key_id = secrets.token_hex(8)
        secret_part = secrets.token_urlsafe(32)
        plaintext_key = f"{self.key_prefix}_live_{key_id}_{secret_part}"

        salt = secrets.token_bytes(16)
        hashed_secret = hashlib.pbkdf2_hmac(
            hash_name='sha256',
            password=secret_part.encode('utf-8'),
            salt=salt,
            iterations=100_000,
            dklen=32
        )

        now = time.time()
        expires_at = (now + ttl_seconds) if ttl_seconds else None

        record = ApiKeyRecord(
            key_id=key_id,
            tenant_id=tenant_id,
            name=name,
            hashed_secret=hashed_secret,
            salt=salt,
            scopes=scopes or {"*"},
            created_at=now,
            expires_at=expires_at,
        )
        self._keys_by_id[key_id] = record
        return plaintext_key, record

    def verify_api_key(
        self,
        plaintext_key: str,
        expected_tenant_id: Optional[str] = None,
        required_scope: Optional[str] = None,
    ) -> ApiKeyRecord:
        parts = plaintext_key.split('_')
        if len(parts) < 4 or parts[0] != self.key_prefix:
            raise ValueError("Malformed API key format")

        key_id = parts[2]
        secret_part = "_".join(parts[3:])

        record = self._keys_by_id.get(key_id)
        if not record:
            raise ValueError("Invalid API key ID")

        if not record.is_active:
            raise ValueError("API key has been revoked or expired")

        if expected_tenant_id and record.tenant_id != expected_tenant_id:
            raise ValueError("API key tenant mismatch")

        candidate_hash = hashlib.pbkdf2_hmac(
            hash_name='sha256',
            password=secret_part.encode('utf-8'),
            salt=record.salt,
            iterations=100_000,
            dklen=32
        )

        if not hmac.compare_digest(record.hashed_secret, candidate_hash):
            raise ValueError("Invalid API key secret")

        if required_scope:
            if required_scope not in record.scopes and "*" not in record.scopes:
                raise ValueError(f"API key missing required scope: '{required_scope}'")

        return record

    def revoke_api_key(self, key_id: str) -> bool:
        record = self._keys_by_id.get(key_id)
        if not record or record.revoked_at is not None:
            return False
        record.revoked_at = time.time()
        return True


# ---------------------------------------------------------------------------
# Passkeys / WebAuthn Engine
# ---------------------------------------------------------------------------

class PasskeyAuthEngine:
    """
    WebAuthn / Passkey Authentication Engine supporting ECDSA P-256 (ES256)
    and Ed25519 cryptographic challenges and assertions.
    """

    def __init__(self, rp_id: str = "nexus.cloud", challenge_ttl_seconds: int = 300) -> None:
        self.rp_id = rp_id
        self.challenge_ttl_seconds = challenge_ttl_seconds
        self._pending_challenges: Dict[str, Tuple[str, str, float]] = {}
        self._credentials: Dict[str, PasskeyCredential] = {}

    def generate_challenge(self, user_id: str, tenant_id: str) -> str:
        """Create a cryptographically random challenge."""
        challenge = secrets.token_urlsafe(32)
        expires_at = time.time() + self.challenge_ttl_seconds
        self._pending_challenges[challenge] = (user_id, tenant_id, expires_at)
        return challenge

    def register_credential(
        self,
        credential_id: str,
        user_id: str,
        tenant_id: str,
        public_key_pem: bytes,
        algorithm: str = "ES256"
    ) -> PasskeyCredential:
        if algorithm not in ("ES256", "EdDSA"):
            raise ValueError(f"Unsupported passkey algorithm: {algorithm}")

        cred = PasskeyCredential(
            credential_id=credential_id,
            user_id=user_id,
            tenant_id=tenant_id,
            public_key_pem=public_key_pem,
            algorithm=algorithm,
            sign_count=0
        )
        self._credentials[credential_id] = cred
        return cred

    def verify_assertion(
        self,
        credential_id: str,
        challenge: str,
        authenticator_data: bytes,
        client_data_json: bytes,
        signature: bytes,
        expected_sign_count: Optional[int] = None,
    ) -> bool:
        # 1. Challenge lookup
        challenge_info = self._pending_challenges.pop(challenge, None)
        if not challenge_info:
            raise ValueError("Invalid or expired WebAuthn challenge")

        user_id, tenant_id, expires_at = challenge_info
        if time.time() > expires_at:
            raise ValueError("WebAuthn challenge expired")

        # 2. ClientDataJSON verification
        try:
            client_data = json.loads(client_data_json.decode('utf-8'))
        except Exception:
            raise ValueError("Malformed clientDataJSON")

        if client_data.get("challenge") != challenge:
            raise ValueError("clientDataJSON challenge mismatch")

        # 3. Credential lookup
        cred = self._credentials.get(credential_id)
        if not cred:
            raise ValueError("Unknown passkey credential ID")

        if cred.user_id != user_id or cred.tenant_id != tenant_id:
            raise ValueError("Credential does not belong to the challenged user/tenant")

        # 4. Compute verification data: authenticatorData || SHA256(clientDataJSON)
        client_data_hash = hashlib.sha256(client_data_json).digest()
        signed_data = authenticator_data + client_data_hash

        # 5. Cryptographic signature verification
        if cred.algorithm == "ES256":
            public_key = serialization.load_pem_public_key(cred.public_key_pem)
            if not isinstance(public_key, ec.EllipticCurvePublicKey):
                raise ValueError("Stored public key is not an EllipticCurvePublicKey")

            try:
                public_key.verify(
                    signature,
                    signed_data,
                    ec.ECDSA(hashes.SHA256())
                )
            except InvalidSignature:
                raise ValueError("Cryptographic passkey signature verification failed")

        elif cred.algorithm == "EdDSA":
            public_key = serialization.load_pem_public_key(cred.public_key_pem)
            if not isinstance(public_key, ed25519.Ed25519PublicKey):
                raise ValueError("Stored public key is not an Ed25519PublicKey")

            try:
                public_key.verify(signature, signed_data)
            except InvalidSignature:
                raise ValueError("Cryptographic passkey EdDSA signature verification failed")
        else:
            raise ValueError(f"Unsupported algorithm: {cred.algorithm}")

        # 6. Sign count increment
        if expected_sign_count is not None:
            if expected_sign_count <= cred.sign_count:
                raise ValueError("Possible passkey clone detected: sign count did not increment")
            cred.sign_count = expected_sign_count
        else:
            cred.sign_count += 1

        return True


class CryptoAuth:
    """High-level unified facade for Passkeys, API Keys, JWTs, and Sessions."""

    def __init__(self, rp_id: str = "nexus.cloud", secret_key: Optional[bytes] = None):
        self.secret_key = secret_key or secrets.token_bytes(32)
        self.session_mgr = SessionManager()
        self.jwt_vault = JwtVault(
            secret_key=self.secret_key,
            issuer="nexus.cloud.auth",
            audience="nexus.cloud.api",
            session_manager=self.session_mgr,
        )
        self.api_vault = ApiKeyVault(key_prefix="nx")
        self.passkey_engine = PasskeyAuthEngine(rp_id=rp_id)

    def create_api_key(self, tenant_id: str, name: str, roles: List[str] = None) -> Tuple[str, str]:
        scopes = {f"role:{r}" for r in (roles or ["member"])}
        raw_key, record = self.api_vault.generate_api_key(
            tenant_id=tenant_id,
            name=name,
            scopes=scopes
        )
        return raw_key, record.key_id

    def issue_jwt(self, user_id: str, tenant_id: str, roles: List[str] = None, ttl_seconds: int = 3600) -> str:
        session = self.session_mgr.create_session(user_id=user_id, tenant_id=tenant_id, ttl_seconds=ttl_seconds)
        role = roles[0] if roles else "member"
        return self.jwt_vault.mint_token(
            user_id=user_id,
            tenant_id=tenant_id,
            role=role,
            permissions=roles or ["member"],
            session_id=session.session_id,
            ttl_seconds=ttl_seconds
        )

    def verify_jwt(self, token: str) -> Dict[str, Any]:
        return self.jwt_vault.verify_token(token)

    def initiate_passkey_registration(self, user_id: str, tenant_id: str, user_name: str = "") -> Dict[str, Any]:
        challenge = self.passkey_engine.generate_challenge(user_id=user_id, tenant_id=tenant_id)
        return {"challenge": challenge, "user_id": user_id, "tenant_id": tenant_id}
