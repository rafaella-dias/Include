from dotenv import load_dotenv
from sqlalchemy.pool import NullPool
import os

load_dotenv()

class Config():
    SECRET_KEY = os.getenv("SENHA_SECRETA")

    SQLALCHEMY_DATABASE_URI = os.getenv("DATABASE_URL")
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        "poolclass": NullPool,
        "connect_args": {"prepare_threshold": None},
    }

    SESSION_COOKIE_SECURE = os.getenv("VERCEL") == "1"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    SUPABASE_URL = os.getenv("SUPABASE_URL")
    SUPABASE_KEY = os.getenv("SUPABASE_KEY")
    SUPABASE_BUCKET = os.getenv("SUPABASE_BUCKET")