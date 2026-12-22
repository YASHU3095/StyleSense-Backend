from fastapi import APIRouter, Depends, HTTPException,status
from sqlalchemy.orm import Session

from app.core.dependencies import get_current_user
from app.database.connection import get_db
from app.models.user import User
from app.schemas.auth import(
    RegisterRequest,
    LoginRequest,
    UserResponse,
    TokenResponse
)

from app.core.security import(
    hash_password,
    verify_password,
    create_access_token
)


router = APIRouter(prefix="/auth",tags=["Authentication"])

@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED
)

def register(data: RegisterRequest,db:Session=Depends(get_db)):
    
    existing_user = db.query(user).filter(
        user.email==data.email
    ).first()
    
    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email alrready registered"
        )
    
    new_user = user(
        name = data.name,
        email = data.email,
        hashed_password = hash_password(data.password)
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    return new_user

@router.post("/login",response_model=TokenResponse)
def login(data:LoginRequest,db: Session=Depends(get_db)):
    
    user=db.query(user).filter(
        user.email==data.email
    ).first()
    

    if not user or not verify_password(
        data.passsword,user.hashed_password
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid Email or password"
        )
    
    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="Account is inactive"
        )
    token = create_access_token(user_id)
    
    return{
        "access_token":token,
        "token_type":"bearer"
    }
    

@router.get("/me",response_model= UserResponse)
def get_my_profile(
    current_user: User = Depends(get_current_user)
):
    return current_user