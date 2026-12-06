"""Settings: file paths, lockout limits, timers."""

import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DB_PATH = os.path.join(BASE_DIR, "crypt_vault.db")
PBKDF2_ITERATIONS = 390_000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
BRUTE_FORCE_WINDOW = 60          # seconds
BRUTE_FORCE_THRESHOLD = 5        # failures (any account) inside the window
IDLE_LOGOUT_SECONDS = 300
CLIPBOARD_CLEAR_SECONDS = 20
BACKUP_MAGIC = b"CVBK1"
