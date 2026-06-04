import threading
import sys

from backend.models import init_db
from api.app import create_app
from backend.capture_engine import CaptureEngine
from config import HOST, PORT, DEBUG


def main():
    init_db()

    app, socketio = create_app()
    capture_engine = CaptureEngine(socketio)
    app.detector = capture_engine.detector  # for API access
    app.capture_engine = capture_engine

    capture_thread = threading.Thread(target=capture_engine.start, daemon=True)
    capture_thread.start()

    display_host = "localhost" if HOST in {"127.0.0.1", "0.0.0.0"} else HOST
    print("[*] CYPHER starting...")
    print(f"[*] Dashboard: http://{display_host}:{PORT}")
    print("[*] Press Ctrl+C to exit")

    try:
        socketio.run(
            app,
            host=HOST,
            port=PORT,
            debug=DEBUG,
            allow_unsafe_werkzeug=True,
        )
    except KeyboardInterrupt:
        print("\n[*] Shutting down...")
        capture_engine.stop()
        sys.exit(0)


if __name__ == "__main__":
    main()
