from datetime import datetime, timedelta, timezone

import jwb
from pwdlib import PasswordHash

from app.database.connection import settings

password_Hash = PasswordHash.recommended()

def hash_password(passwaord:str):
    return password_Hash.hash(password)

def verify_password(password: str , hashed_password : str):
    return password_Hash.verify(password, hashed_password)

def create_access_token(user_id: int):
    
    expire = datetime.now(timezone.utc)+timedelta(
    minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    
    payload= {
        "sub":str(user_id),
        "exp":expire,
        "type":"access"
    }
    
    return jwt.encode(
        payload,
        settings.SECRET_KEY,
        algorithm=settings.ALGORITHM
    )