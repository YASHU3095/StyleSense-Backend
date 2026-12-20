from fastapi import FastAPI

from app.database.connection import base,engine
from app.models.user import User
from app.routes.auth import router as auth_router

Base.metadata.create_all(bind=engine)

app = FastAPI(
    tilte = "StyleSense API",
    description="StyleSense Authenication Backend",
    version="1.0.0"
)

app.include_router(auth_router)

@app.get("/")
def home():
    return{
        "message":"Welcome to StyleSense API"
    }

@app.get("/health")
def health():
    return{
        "status":"healthy"
    }
