
from datetime import datetime, timedelta, timezone
import secrets
import hashlib

import jwt
from pwdlib import PasswordHash

from app.database.connection import settings

password_hash = PasswordHash.recommended()


def hash_password(password: str):
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str):
    return password_hash.verify(password, hashed_password)


def create_access_token(user_id: int):

    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )

    payload = {
        "sub": str(user_id),
        "exp": expire,
        "type": "access"
    }

    return jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM
    )


def create_refresh_token():

    return secrets.token_urlsafe(48)


def hash_refresh_token(token: str):

    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def refresh_token_expiry():

    return datetime.now(timezone.utc) + timedelta(days=7)

def create_password_reset_token():
    return secrets.token_urlsafe(48)


def password_reset_token_expiry():
    return datetime.now(timezone.utc) + timedelta(minutes=15)