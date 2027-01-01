
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.user import User
from app.models.refresh_token import RefreshToken
from app.models.password_reset import PasswordResetToken

from app.core.security import (
    create_password_reset_token,
    password_reset_token_expiry
)

from app.schemas.auth import (
    RegisterRequest,
    LoginRequest,
    UserResponse,
    RefreshRequest,
    TokenPairResponse
)

from app.schemas.auth import (
    ForgotPasswordRequest,
    ResetPasswordRequest
)

from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    hash_refresh_token,
    refresh_token_expiry
)

from app.core.dependencies import get_current_user


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"]
)


# ==========================================
# 1. REGISTER API
# ==========================================

@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED
)
def register(
    data: RegisterRequest,
    db: Session = Depends(get_db)
):

    # Check whether email already exists
    existing_user = db.query(User).filter(
        User.email == data.email
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    # Hash password
    new_user = User(
        name=data.name,
        email=data.email,
        hashed_password=hash_password(data.password)
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return new_user


# ==========================================
# 2. LOGIN API
# ==========================================

@router.post(
    "/login",
    response_model=TokenPairResponse
)
def login(
    data: LoginRequest,
    db: Session = Depends(get_db)
):

    # Find user by email
    user = db.query(User).filter(
        User.email == data.email
    ).first()

    # Verify credentials
    if not user or not verify_password(
        data.password,
        user.hashed_password
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    # Check account status
    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="Account is inactive"
        )

    # Generate access token
    access_token = create_access_token(user.id)

    # Generate refresh token
    refresh_token = create_refresh_token()

    # Store hashed refresh token
    db_token = RefreshToken(
        user_id=user.id,
        token_hash=hash_refresh_token(refresh_token),
        expires_at=refresh_token_expiry()
    )

    db.add(db_token)
    db.commit()

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }


# ==========================================
# 3. GET CURRENT USER API
# ==========================================

@router.get(
    "/me",
    response_model=UserResponse
)
def get_my_profile(
    current_user: User = Depends(get_current_user)
):

    return current_user


# ==========================================
# 4. REFRESH TOKEN API
# ==========================================

@router.post(
    "/refresh",
    response_model=TokenPairResponse
)
def refresh_access_token(
    data: RefreshRequest,
    db: Session = Depends(get_db)
):

    # Hash incoming refresh token
    token_hash = hash_refresh_token(data.refresh_token)

    # Find refresh token and lock row during rotation
    db_token = db.query(RefreshToken).filter(
        RefreshToken.token_hash == token_hash
    ).with_for_update().first()

    if not db_token:
        raise HTTPException(
            status_code=401,
            detail="Invalid refresh token"
        )

    # Check revocation
    if db_token.revoked_at is not None:
        raise HTTPException(
            status_code=401,
            detail="Refresh token has been revoked"
        )

    # Check expiry
    now = datetime.now(timezone.utc)

    if db_token.expires_at <= now:
        raise HTTPException(
            status_code=401,
            detail="Refresh token expired"
        )

    # Find associated user
    user = db.get(User, db_token.user_id)

    if not user or not user.is_active:
        raise HTTPException(
            status_code=401,
            detail="User not found or inactive"
        )

    try:
        # Revoke old refresh token
        db_token.revoked_at = now

        # Generate new access token
        new_access_token = create_access_token(user.id)

        # Generate new refresh token
        new_refresh_token = create_refresh_token()

        # Save new hashed refresh token
        new_db_token = RefreshToken(
            user_id=user.id,
            token_hash=hash_refresh_token(new_refresh_token),
            expires_at=refresh_token_expiry()
        )

        db.add(new_db_token)
        db.commit()

    except Exception:
        db.rollback()
        raise

    return {
        "access_token": new_access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer"
    }


# ==========================================
# 5. LOGOUT API
# ==========================================

@router.post("/logout")
def logout(
    data: RefreshRequest,
    db: Session = Depends(get_db)
):

    # Hash incoming refresh token
    token_hash = hash_refresh_token(data.refresh_token)

    # Find refresh token
    db_token = db.query(RefreshToken).filter(
        RefreshToken.token_hash == token_hash
    ).with_for_update().first()

    if not db_token or db_token.revoked_at is not None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or already revoked refresh token"
        )

    # Revoke refresh token
    db_token.revoked_at = datetime.now(timezone.utc)

    db.commit()

    return {
        "message": "Successfully logged out"
    }


@router.post("/forgot-password")
def forgot_password(
    data: ForgotPasswordRequest,
    db: Session = Depends(get_db)
):
    user = db.query(User).filter(User.email == data.email).first()

    # Return the same response whether the email exists or not.
    if not user:
        return {
            "message": "If the account exists, password reset instructions will be sent."
        }

    raw_token = create_password_reset_token()

    reset_record = PasswordResetToken(
        user_id=user.id,
        token_hash=hash_refresh_token(raw_token),
        expires_at=password_reset_token_expiry()
    )

    db.add(reset_record)
    db.commit()

    # Development only: do not expose reset tokens in production.
    return {
        "message": "Password reset token generated.",
        "reset_token": raw_token
    }


@router.post("/reset-password")
def reset_password(
    data: ResetPasswordRequest,
    db: Session = Depends(get_db)
):
    token_hash = hash_refresh_token(data.token)

    reset_record = (
        db.query(PasswordResetToken)
        .filter(PasswordResetToken.token_hash == token_hash)
        .with_for_update()
        .first()
    )

    if not reset_record:
        raise HTTPException(400, "Invalid password reset token")

    if reset_record.used_at is not None:
        raise HTTPException(400, "Password reset token already used")

    now = datetime.now(timezone.utc)

    if reset_record.expires_at <= now:
        raise HTTPException(400, "Password reset token expired")

    user = db.get(User, reset_record.user_id)

    if not user or not user.is_active:
        raise HTTPException(400, "Invalid user account")

    user.hashed_password = hash_password(data.new_password)
    reset_record.used_at = now

    # Revoke all active refresh tokens after password reset.
    db.query(RefreshToken).filter(
        RefreshToken.user_id == user.id,
        RefreshToken.revoked_at.is_(None)
    ).update(
        {"revoked_at": now},
        synchronize_session=False
    )

    db.commit()

    return {"message": "Password reset successfully. Please login again."}
