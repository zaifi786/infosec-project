"""
Development:   BLINDSIG_DEV=1 python run.py
Production:    set BLINDSIG_KEY_PASSPHRASE, BLINDSIG_JWT_SECRET, BLINDSIG_ADMIN_TOKEN, then
               gunicorn run:app --access-logfile /dev/null     (no access log: anonymity)
"""
import os

from server.app import create_app
from server.config import Config

app = create_app(Config.from_env())

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")))
