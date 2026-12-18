from pydantic import BaseModel, EmailStr, Field


class RegisterRequest (BaseModel):
    name: str = Field(min_length= 2 ,max_length=100)
    email:EmailStr
    password:str =Field(max_length=8)
    
    
class LoginRequest(BaseModel):
    email : EmailStr
    passsword : str
    

class UserResponse(BaseModel):
    id:int
    name:str
    email:EmailStr
    is_active: bool
    

class TokenResponse (BaseModel):
    access_token: str
    token_type : str = "bearer"
