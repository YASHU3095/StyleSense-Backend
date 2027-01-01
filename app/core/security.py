
from datetime import datetime, timedelta, timezone

import jwt
from pwdlib import PasswordHash

from app.database.connection import settings

password_hash = PasswordHash.recommended()


# Hash password
def hash_password(password: str):
    return password_hash.hash(password)


# Verify password
def verify_password(password: str, hashed_password: str):
    return password_hash.verify(password, hashed_password)


# Generate JWT token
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
