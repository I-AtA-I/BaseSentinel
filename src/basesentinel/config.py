
import os
from dotenv import load_dotenv
from sqlalchemy import URL

from basesentinel.server_setup import load_environment

# The installed server keeps its .env under %ProgramData%; this is a no-op from source.
load_environment()
load_dotenv()


class Config:
    SECRET_KEY = os.getenv("SECRET_KEY")
    PAIRING_CODE_PEPPER = os.getenv("PAIRING_CODE_PEPPER")

    SQLALCHEMY_DATABASE_URI = URL.create(
        drivername="mysql+pymysql",
        username=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        host=os.getenv("DB_HOST", "127.0.0.1"),
        port=int(os.getenv("DB_PORT", "3305")),
        database=os.getenv("DB_NAME", "basesentinel"),
    )

    SQLALCHEMY_TRACK_MODIFICATIONS = False
