import os
from flask import Flask
from flask_socketio import SocketIO

from config import SECRET_KEY, BASE_DIR

socketio = SocketIO(cors_allowed_origins="*", async_mode="threading")


def create_app():
    FRONTEND = os.path.join(BASE_DIR, "frontend")
    app = Flask(__name__, static_folder=FRONTEND, static_url_path="")
    app.config["SECRET_KEY"] = SECRET_KEY
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

    from api.routes import api_bp
    app.register_blueprint(api_bp)

    socketio.init_app(app)

    @app.route("/")
    def index():
        return app.send_static_file("index.html")

    @socketio.on("connect")
    def handle_connect():
        pass

    @socketio.on("disconnect")
    def handle_disconnect():
        pass

    return app, socketio
