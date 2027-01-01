
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.models.user import User
from app.models.refresh_token import RefreshToken

from app.schemas.user import (
    UserProfileUpdate,
    ChangePasswordRequest,
    UserProfileResponse
)

from app.core.dependencies import get_current_user

from app.core.security import (
    hash_password,
    verify_password
)


router = APIRouter(
    prefix="/users",
    tags=["User Management"]
)


# ==========================================
# 1. GET USER PROFILE
# ==========================================

@router.get(
    "/profile",
    response_model=UserProfileResponse
)
def get_profile(
    current_user: User = Depends(get_current_user)
):

    return current_user


# ==========================================
# 2. UPDATE USER PROFILE
# ==========================================

@router.put(
    "/profile",
    response_model=UserProfileResponse
)
def update_profile(
    data: UserProfileUpdate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    # Get only fields provided by frontend
    update_data = data.model_dump(exclude_unset=True)

    if not update_data:
        raise HTTPException(
            status_code=400,
            detail="Please provide at least one field to update"
        )

    # Do not allow null values
    if any(value is None for value in update_data.values()):
        raise HTTPException(
            status_code=400,
            detail="Name and email cannot be null"
        )

    # Check if email is already used
    if "email" in update_data:

        existing_user = db.query(User).filter(
            User.email == update_data["email"],
            User.id != current_user.id
        ).first()

        if existing_user:
            raise HTTPException(
                status_code=409,
                detail="Email already registered by another user"
            )

    # Update profile fields
    for field, value in update_data.items():
        setattr(current_user, field, value)

    db.commit()
    db.refresh(current_user)

    return current_user


# ==========================================
# 3. CHANGE PASSWORD
# ==========================================

@router.put("/change-password")
def change_password(
    data: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):

    # Verify old password
    if not verify_password(
        data.old_password,
        current_user.hashed_password
    ):
        raise HTTPException(
            status_code=400,
            detail="Current password is incorrect"
        )

    # Prevent using the same password
    if verify_password(
        data.new_password,
        current_user.hashed_password
    ):
        raise HTTPException(
            status_code=400,
            detail="New password must be different"
        )

    # Hash and update new password
    current_user.hashed_password = hash_password(
        data.new_password
    )

    # Revoke all active refresh tokens
    now = datetime.now(timezone.utc)

    db.query(RefreshToken).filter(
        RefreshToken.user_id == current_user.id,
        RefreshToken.revoked_at.is_(None)
    ).update(
        {"revoked_at": now},
        synchronize_session=False
    )

    db.commit()

    return {
        "message": "Password changed successfully. Please login again."
    }
