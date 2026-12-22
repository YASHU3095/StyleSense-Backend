from fastapi import Depends,HTTPException,status
from fastapi.security import HTTPBearer , HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
import jwt 

from app.database.connection import get_db,settings
from app.models.user import User

bearer_scheme = HTTPBearer()

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db : Session = Depends(get_db)
):
    
    token = credentials.credentials
    
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=(settings.ALGORITHM)
        )
        
        user_id = int(user_id)
        
    except(jwt.InvalidTokenError,ValueError):
        raise HTTPException(
            status_code=401
            detail="Invalid or Expired token"
        )
        
    User = db.get(User,user_id)
    
    if not user or not user.is_active:
        raise HTTPException(
            status_code=401,
            detail="User not Found or Inactive"
        )
        
    return user