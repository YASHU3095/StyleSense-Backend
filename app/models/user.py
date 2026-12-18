from sqlalchemy import String,Integer,Boolean
from sqlalchemy.orm import Mapped, mapped_column
from app.database.connection import Base

class User(Base):
    __tablename__ = "users"
    
    id:Mapped[int]=mapped_column(
        Integer,primary_key=True, index=True
    )
    
name:Mapped[str]=mapped_column(String(100))

email:Mapped[str]=mapped_column(
    String(255),unique=True,index=True
)

hashed_password :Mapped[str]=mapped_column(String(255))

is_active : Mapped[bool] = mapped_column(
    Boolean,default=True
)