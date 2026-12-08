"""Validate JWTs supplied by an OIDC-aware reverse proxy or API client."""

import os
from functools import lru_cache

from flask import g, jsonify, request


@lru_cache(maxsize=1)
def keys(url):
    from jwt import PyJWKClient

    return PyJWKClient(url)


def authorize(issuer):
    import jwt

    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    try:
        jwks = os.environ["DLP_JWKS_URL"]
        audience = os.environ["DLP_AUDIENCE"]
        if (
            not jwks.startswith("https://")
            or not issuer.startswith("https://")
            or not audience
        ):
            raise ValueError("Invalid issuer configuration")
        claims = jwt.decode(
            token,
            keys(jwks).get_signing_key_from_jwt(token).key,
            algorithms=["RS256"],
            audience=audience,
            issuer=issuer,
            options={"require": ["sub", "exp", "iss", "aud"]},
        )
    except (jwt.PyJWTError, KeyError, ValueError):
        return jsonify(error="Valid authentication required."), 401
    roles = claims.get(os.environ.get("DLP_ROLE_CLAIM", "roles"), [])
    if not isinstance(roles, list) or not all(isinstance(role, str) for role in roles):
        roles = []
    allowed = {"operator", "policy_admin", "reviewer", "auditor"}
    if request.method == "POST":
        permissions = {
            "runs": {"operator"},
            "upload": {"operator"},
            "current_policy": {"policy_admin"},
            "restore_policy": {"policy_admin"},
            "preview": {"policy_admin"},
            "decide": {"reviewer"},
        }
        allowed = permissions.get(request.endpoint, set())
    if not allowed.intersection(roles):
        return jsonify(error="Insufficient role."), 403
    g.audit_actor = claims["sub"]
