"""gunicorn settings for hosts that give you a process + a persistent disk (Railway volume, VPS, Docker)."""
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
workers = 1          # REQUIRED: key cache, rate limiter and signer cache live in the process
threads = 8          # concurrency comes from threads; SQLite serialises writers safely
timeout = 60
accesslog = None     # REQUIRED for anonymity: an access log would record client IP + time of every /submit
errorlog = "-"
loglevel = "warning"
