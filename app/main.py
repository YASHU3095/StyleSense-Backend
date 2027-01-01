
from fastapi import FastAPI

from app.database.connection import Base, engine

from app.models.user import User
from app.models.refresh_token import RefreshToken
from app.models.password_reset import PasswordResetToken

from app.routes.auth import router as auth_router
from app.routes.users import router as users_router



# Create database tables
Base.metadata.create_all(bind=engine)


app = FastAPI(
    title="StyleSense API",
    description="StyleSense Authentication and User Management Backend",
    version="1.0.0"
)


# Register routers
app.include_router(auth_router)
app.include_router(users_router)


@app.get("/")
def home():
    return {
        "message": "Welcome to StyleSense API"
    }


@app.get("/health")
def health():
    return {
        "status": "healthy"
    }
