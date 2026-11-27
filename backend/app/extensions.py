"""Flask extension instances initialized once and bound in create_app()."""

from flask_cors import CORS
from flask_jwt_extended import JWTManager
from flask_socketio import SocketIO
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
jwt = JWTManager()
cors = CORS()
socketio = SocketIO(async_mode="threading", cors_allowed_origins="*")

