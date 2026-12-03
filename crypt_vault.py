#!/usr/bin/env python3
"""
CRYPT//VAULT  -  Cyberpunk Password Manager
===========================================
Features
  1. Secure login ............ PBKDF2-HMAC-SHA256 + unique random salt per user (stored in SQLite)
  2. Password rules/lockout .. 12+ chars, upper/lower/digit/symbol; 5 bad logins = 5 min lock
  3. Roles ................... ADMIN (users, audit, alerts, backup) / STAFF (own vault only)
  4. Audit log ............... every important action is recorded (who / what / when / severity)
  5. Intrusion alert ......... brute-force, locked accounts, SQL-injection attempts -> red alert
  6. Encryption (AES) ........ AES-256-GCM for every stored secret; key derived from your password
  7. Backup & restore ........ AES-256-GCM encrypted backup file (passphrase protected)
  8. Input validation ........ strict validation + parameterized queries + SQLi pattern blocking

Install:   pip install cryptography
Run:       python crypt_vault.py
(tkinter ships with Python; on Debian/Ubuntu: sudo apt install python3-tk)
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import string
import tempfile
import time
from collections import deque
from datetime import datetime

import tkinter as tk
from tkinter import ttk, filedialog

# Use cryptography when it is available, with PyCryptodome as a compatible
# fallback.  Supplying a clear startup error is preferable to an unresolved
# AESGCM reference if neither supported package is installed.
try:
    from cryptography.exceptions import InvalidTag  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore[import-not-found]
except ImportError:
    try:
        from Crypto.Cipher import AES as _CryptoAES  # type: ignore[import-not-found]

        class InvalidTag(Exception):
            pass

        class AESGCM:
            def __init__(self, key):
                self.key = key

            def encrypt(self, nonce, plaintext, aad=b""):
                cipher = _CryptoAES.new(self.key, _CryptoAES.MODE_GCM, nonce=nonce)
                if aad:
                    cipher.update(aad)
                ciphertext, tag = cipher.encrypt_and_digest(plaintext)
                return ciphertext + tag

            def decrypt(self, nonce, ciphertext_and_tag, aad=b""):
                cipher = _CryptoAES.new(self.key, _CryptoAES.MODE_GCM, nonce=nonce)
                if aad:
                    cipher.update(aad)
                try:
                    return cipher.decrypt_and_verify(ciphertext_and_tag[:-16], ciphertext_and_tag[-16:])
                except ValueError as ex:
                    raise InvalidTag(str(ex)) from ex
    except ImportError as ex:
        raise RuntimeError(
            "CRYPT//VAULT requires 'cryptography' (or 'pycryptodome'). "
            "Install it with: pip install cryptography"
        ) from ex

# ----------------------------------------------------------------------------
# CONFIG
# ----------------------------------------------------------------------------
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "crypt_vault.db")
PBKDF2_ITERATIONS = 390_000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
BRUTE_FORCE_WINDOW = 60          # seconds
BRUTE_FORCE_THRESHOLD = 5        # failures (any account) inside the window
IDLE_LOGOUT_SECONDS = 300
CLIPBOARD_CLEAR_SECONDS = 20
BACKUP_MAGIC = b"CVBK1"

# ----------------------------------------------------------------------------
# INPUT VALIDATION / SQL INJECTION BLOCKING
# ----------------------------------------------------------------------------
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
SQLI_RE = re.compile(
    r"(--|/\*|\*/|;|\bunion\b|\bselect\b|\binsert\b|\bupdate\b|\bdelete\b|\bdrop\b|"
    r"\balter\b|\bexec\b|\bxp_|\bpragma\b|\battach\b|\bor\b\s+['\"]?\w+['\"]?\s*=\s*['\"]?\w+|"
    r"'\s*(or|and)\s|\bsleep\s*\()",
    re.IGNORECASE,
)


class ValidationError(Exception):
    pass


def clean_text(value, field, max_len=100, required=True, scan_sqli=True):
    """Validate a user-supplied string. Raises ValidationError if rejected."""
    if value is None:
        value = ""
    value = value.strip()
    if required and not value:
        raise ValidationError(f"{field} is required.")
    if len(value) > max_len:
        raise ValidationError(f"{field} is too long (max {max_len}).")
    if any(ord(c) < 32 and c not in "\n\t" for c in value):
        raise ValidationError(f"{field} contains illegal control characters.")
    if scan_sqli and SQLI_RE.search(value):
        raise ValidationError(f"{field} contains blocked SQL patterns.")
    return value


def password_problems(password, username=""):
    """Password policy. Returns a list of unmet rules (empty list = OK)."""
    p = []
    if len(password) < 12:
        p.append("at least 12 characters")
    if len(password) > 128:
        p.append("at most 128 characters")
    if not re.search(r"[a-z]", password):
        p.append("a lowercase letter")
    if not re.search(r"[A-Z]", password):
        p.append("an uppercase letter")
    if not re.search(r"\d", password):
        p.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        p.append("a symbol (!@#$...)")
    if username and username.lower() in password.lower():
        p.append("must not contain the username")
    if re.search(r"(.)\1{3,}", password):
        p.append("no character repeated 4+ times")
    return p


def generate_password(length=20):
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+[]{}"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(length))
        if not password_problems(pw):
            return pw


# ----------------------------------------------------------------------------
# CRYPTO HELPERS
# ----------------------------------------------------------------------------
def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


def derive_vault_key(password, kdf_salt):
    """Separate salt + scrypt -> 256-bit AES key (independent from the login hash)."""
    return hashlib.scrypt(password.encode(), salt=kdf_salt, n=2 ** 14, r=8, p=1, dklen=32)


def aes_encrypt(key, plaintext, aad=b""):
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode(), aad)
    return base64.b64encode(nonce + ct).decode()


def aes_decrypt(key, token, aad=b""):
    raw = base64.b64decode(token)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad).decode()


# ----------------------------------------------------------------------------
# CORE (database + security logic, no GUI)
# ----------------------------------------------------------------------------
class VaultCore:
    def __init__(self, path=DB_PATH):
        self.path = path
        self.on_alert = None                     # callback(message) set by the GUI
        self.recent_failures = deque()
        self.connect()

    # ---- database -----------------------------------------------------
    def connect(self):
        self.db = sqlite3.connect(self.path)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                pw_hash BLOB NOT NULL,
                salt BLOB NOT NULL,
                kdf_salt BLOB NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('Admin','Staff')),
                failed INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0,
                created TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS entries(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                site TEXT NOT NULL,
                login TEXT NOT NULL,
                secret_enc TEXT NOT NULL,
                notes_enc TEXT NOT NULL,
                created TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                details TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'INFO'
            );
            """
        )
        self.db.commit()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def close(self):
        self.db.close()

    @staticmethod
    def now():
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ---- audit / alerts -------------------------------------------------
    def log(self, username, action, details="", severity="INFO"):
        self.db.execute(
            "INSERT INTO audit(ts, username, action, details, severity) VALUES(?,?,?,?,?)",
            (self.now(), username or "-", action, details[:500], severity),
        )
        self.db.commit()

    def alert(self, username, action, details):
        self.log(username, action, details, "ALERT")
        if self.on_alert:
            self.on_alert(f"{action}\n{details}")

    def get_log(self, severity=None, limit=500):
        if severity:
            rows = self.db.execute(
                "SELECT * FROM audit WHERE severity=? ORDER BY id DESC LIMIT ?", (severity, limit))
        else:
            rows = self.db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        return rows.fetchall()

    def _record_failure(self, who):
        t = time.time()
        self.recent_failures.append(t)
        while self.recent_failures and t - self.recent_failures[0] > BRUTE_FORCE_WINDOW:
            self.recent_failures.popleft()
        if len(self.recent_failures) >= BRUTE_FORCE_THRESHOLD:
            n = len(self.recent_failures)
            self.recent_failures.clear()
            self.alert(who, "BRUTE-FORCE SUSPECTED",
                       f"{n} failed logins within {BRUTE_FORCE_WINDOW}s (last target: {who}).")

    def report_injection(self, username, field, value):
        self.alert(username, "SQL INJECTION BLOCKED",
                   f"Field '{field}' contained a malicious pattern: {value[:80]!r}")

    # ---- users ----------------------------------------------------------
    def has_users(self):
        return self.db.execute("SELECT COUNT(*) FROM users").fetchone()[0] > 0

    def create_user(self, username, password, role, actor="system"):
        if role not in ("Admin", "Staff"):
            raise ValidationError("Invalid role.")
        if not USERNAME_RE.match(username or ""):
            raise ValidationError("Username: 3-32 chars, letters/digits/._- only.")
        problems = password_problems(password, username)
        if problems:
            raise ValidationError("Password needs: " + ", ".join(problems) + ".")
        if self.db.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone():
            raise ValidationError("That username already exists.")
        salt, kdf_salt = os.urandom(16), os.urandom(16)
        self.db.execute(
            "INSERT INTO users(username, pw_hash, salt, kdf_salt, role, created) VALUES(?,?,?,?,?,?)",
            (username, hash_password(password, salt), salt, kdf_salt, role, self.now()),
        )
        self.db.commit()
        self.log(actor, "USER CREATED", f"{username} ({role})")

    def list_users(self):
        return self.db.execute("SELECT * FROM users ORDER BY id").fetchall()

    def authenticate(self, username, password):
        """Returns (status, user_row, vault_key, message)."""
        if not USERNAME_RE.match(username or ""):
            if SQLI_RE.search(username or ""):
                self.report_injection("login-form", "username", username)
                return "bad", None, None, "Input rejected."
            self._record_failure(username or "?")
            return "bad", None, None, "Invalid credentials."

        row = self.db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if row is None:
            hash_password(password, b"\x00" * 16)               # equalise timing
            self.log(username, "LOGIN FAILED", "unknown username", "WARN")
            self._record_failure(username)
            return "bad", None, None, "Invalid credentials."

        if row["locked_until"] > time.time():
            left = int(row["locked_until"] - time.time())
            self.log(username, "LOGIN BLOCKED", "account is locked", "WARN")
            return "locked", None, None, f"Account locked. Try again in {left // 60}m {left % 60}s."

        candidate = hash_password(password, row["salt"])
        if not hmac.compare_digest(candidate, row["pw_hash"]):
            failed = row["failed"] + 1
            self.log(username, "LOGIN FAILED", f"bad password (attempt {failed})", "WARN")
            self._record_failure(username)
            if failed >= MAX_FAILED_ATTEMPTS:
                self.db.execute("UPDATE users SET failed=?, locked_until=? WHERE id=?",
                                (failed, time.time() + LOCKOUT_SECONDS, row["id"]))
                self.db.commit()
                self.alert(username, "ACCOUNT LOCKED",
                           f"{failed} failed attempts. Locked for {LOCKOUT_SECONDS // 60} min.")
                return "locked", None, None, f"Too many attempts. Account locked for {LOCKOUT_SECONDS // 60} minutes."
            self.db.execute("UPDATE users SET failed=? WHERE id=?", (failed, row["id"]))
            self.db.commit()
            left = MAX_FAILED_ATTEMPTS - failed
            return "bad", None, None, f"Invalid credentials. {left} attempt(s) left."

        self.db.execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (row["id"],))
        self.db.commit()
        self.log(username, "LOGIN OK", f"role={row['role']}")
        key = derive_vault_key(password, row["kdf_salt"])
        return "ok", row, key, "Access granted."

    def unlock_user(self, user_id, actor):
        row = self.db.execute("SELECT username FROM users WHERE id=?", (user_id,)).fetchone()
        if row:
            self.db.execute("UPDATE users SET failed=0, locked_until=0 WHERE id=?", (user_id,))
            self.db.commit()
            self.log(actor, "ACCOUNT UNLOCKED", row["username"])

    def delete_user(self, user_id, actor):
        row = self.db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
        if not row:
            return
        if row["role"] == "Admin":
            admins = self.db.execute("SELECT COUNT(*) FROM users WHERE role='Admin'").fetchone()[0]
            if admins <= 1:
                raise ValidationError("Cannot delete the last Admin.")
        self.db.execute("DELETE FROM users WHERE id=?", (user_id,))
        self.db.commit()
        self.log(actor, "USER DELETED", row["username"], "WARN")

    def change_password(self, user, old_pw, new_pw, old_key):
        """Verify old password, re-encrypt the whole vault under the new key."""
        row = self.db.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
        if not hmac.compare_digest(hash_password(old_pw, row["salt"]), row["pw_hash"]):
            self.log(user["username"], "PASSWORD CHANGE FAILED", "wrong current password", "WARN")
            raise ValidationError("Current password is wrong.")
        problems = password_problems(new_pw, user["username"])
        if problems:
            raise ValidationError("Password needs: " + ", ".join(problems) + ".")
        salt, kdf_salt = os.urandom(16), os.urandom(16)
        new_key = derive_vault_key(new_pw, kdf_salt)
        aad = self._aad(user["id"])
        try:
            with self.db:                                            # one atomic transaction
                for e in self.db.execute("SELECT * FROM entries WHERE owner_id=?", (user["id"],)).fetchall():
                    self.db.execute(
                        "UPDATE entries SET secret_enc=?, notes_enc=? WHERE id=?",
                        (aes_encrypt(new_key, aes_decrypt(old_key, e["secret_enc"], aad), aad),
                         aes_encrypt(new_key, aes_decrypt(old_key, e["notes_enc"], aad), aad), e["id"]))
                self.db.execute("UPDATE users SET pw_hash=?, salt=?, kdf_salt=? WHERE id=?",
                                (hash_password(new_pw, salt), salt, kdf_salt, user["id"]))
        except InvalidTag:
            raise ValidationError("Vault decryption failed; password not changed.")
        self.log(user["username"], "PASSWORD CHANGED", "vault re-encrypted")
        return new_key

    # ---- vault entries (AES-256-GCM) ------------------------------------
    @staticmethod
    def _aad(owner_id):
        return f"cryptvault|{owner_id}".encode()

    def add_entry(self, owner, key, site, login, secret, notes):
        site = clean_text(site, "Site", 100)
        login = clean_text(login, "Login", 100)
        notes = clean_text(notes, "Notes", 500, required=False, scan_sqli=False)
        if not secret or len(secret) > 256:
            raise ValidationError("Password is required (max 256 chars).")
        aad = self._aad(owner["id"])
        self.db.execute(
            "INSERT INTO entries(owner_id, site, login, secret_enc, notes_enc, created) VALUES(?,?,?,?,?,?)",
            (owner["id"], site, login, aes_encrypt(key, secret, aad), aes_encrypt(key, notes, aad), self.now()))
        self.db.commit()
        self.log(owner["username"], "ENTRY ADDED", site)

    def update_entry(self, owner, key, entry_id, site, login, secret, notes):
        site = clean_text(site, "Site", 100)
        login = clean_text(login, "Login", 100)
        notes = clean_text(notes, "Notes", 500, required=False, scan_sqli=False)
        if not secret or len(secret) > 256:
            raise ValidationError("Password is required (max 256 chars).")
        aad = self._aad(owner["id"])
        cur = self.db.execute(
            "UPDATE entries SET site=?, login=?, secret_enc=?, notes_enc=? WHERE id=? AND owner_id=?",
            (site, login, aes_encrypt(key, secret, aad), aes_encrypt(key, notes, aad), entry_id, owner["id"]))
        self.db.commit()
        if cur.rowcount:
            self.log(owner["username"], "ENTRY UPDATED", site)

    def delete_entry(self, owner, entry_id):
        row = self.db.execute("SELECT site FROM entries WHERE id=? AND owner_id=?",
                              (entry_id, owner["id"])).fetchone()
        if row:
            self.db.execute("DELETE FROM entries WHERE id=? AND owner_id=?", (entry_id, owner["id"]))
            self.db.commit()
            self.log(owner["username"], "ENTRY DELETED", row["site"], "WARN")

    def list_entries(self, owner, search=""):
        search = (search or "").strip()
        if search:
            like = "%" + search.replace("%", "").replace("_", "") + "%"
            return self.db.execute(
                "SELECT id, site, login, created FROM entries WHERE owner_id=? AND (site LIKE ? OR login LIKE ?) "
                "ORDER BY site COLLATE NOCASE", (owner["id"], like, like)).fetchall()
        return self.db.execute(
            "SELECT id, site, login, created FROM entries WHERE owner_id=? ORDER BY site COLLATE NOCASE",
            (owner["id"],)).fetchall()

    def get_entry(self, owner, key, entry_id, reason="VIEW"):
        row = self.db.execute("SELECT * FROM entries WHERE id=? AND owner_id=?",
                              (entry_id, owner["id"])).fetchone()
        if not row:
            raise ValidationError("Entry not found.")
        aad = self._aad(owner["id"])
        try:
            secret = aes_decrypt(key, row["secret_enc"], aad)
            notes = aes_decrypt(key, row["notes_enc"], aad)
        except InvalidTag:
            self.alert(owner["username"], "TAMPERING DETECTED", f"Entry #{entry_id} failed AES authentication.")
            raise ValidationError("Entry failed integrity check (possible tampering).")
        self.log(owner["username"], f"SECRET {reason}", row["site"])
        return {"id": row["id"], "site": row["site"], "login": row["login"], "secret": secret, "notes": notes}

    # ---- backup / restore -----------------------------------------------
    def backup(self, dest, passphrase, actor):
        problems = password_problems(passphrase)
        if problems:
            raise ValidationError("Backup passphrase needs: " + ", ".join(problems) + ".")
        fd, tmp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            out = sqlite3.connect(tmp)
            with out:
                self.db.backup(out)
            out.close()
            with open(tmp, "rb") as f:
                data = f.read()
        finally:
            os.remove(tmp)
        salt, nonce = os.urandom(16), os.urandom(12)
        key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
        blob = BACKUP_MAGIC + salt + nonce + AESGCM(key).encrypt(nonce, data, BACKUP_MAGIC)
        with open(dest, "wb") as f:
            f.write(blob)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
        self.log(actor, "BACKUP CREATED", os.path.basename(dest))

    def restore(self, src, passphrase, actor):
        with open(src, "rb") as f:
            blob = f.read()
        if not blob.startswith(BACKUP_MAGIC) or len(blob) < 40:
            raise ValidationError("Not a valid CRYPT//VAULT backup file.")
        salt, nonce = blob[5:21], blob[21:33]
        key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2 ** 15, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024)
        try:
            data = AESGCM(key).decrypt(nonce, blob[33:], BACKUP_MAGIC)
        except InvalidTag:
            self.log(actor, "RESTORE FAILED", "wrong passphrase or corrupted file", "WARN")
            raise ValidationError("Wrong passphrase or corrupted backup.")
        fd, tmp = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            with open(tmp, "wb") as f:
                f.write(data)
            chk = sqlite3.connect(tmp)
            ok = chk.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            tables = {r[0] for r in chk.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            has_admin = ok and {"users", "entries", "audit"} <= tables and \
                chk.execute("SELECT COUNT(*) FROM users WHERE role='Admin'").fetchone()[0] > 0
            chk.close()
            if not has_admin:
                raise ValidationError("Backup content failed validation.")
            self.db.close()
            os.replace(tmp, self.path)
        except Exception:
            if os.path.exists(tmp):
                os.remove(tmp)
            self.connect()
            raise
        self.connect()
        self.log(actor, "DATABASE RESTORED", os.path.basename(src), "WARN")


# ----------------------------------------------------------------------------
# GUI THEME
# ----------------------------------------------------------------------------
BG, PANEL, RED, DRED = "#07070b", "#12060a", "#ff0033", "#7a0019"
PINK, CYAN, TXT, DIM = "#ff4d6d", "#00f0ff", "#ffd6dc", "#9a5560"
FONT, FONT_B = ("Consolas", 11), ("Consolas", 11, "bold")
FONT_BIG = ("Consolas", 26, "bold")


def center(win, parent=None):
    win.update_idletasks()
    w, h = win.winfo_width(), win.winfo_height()
    if parent is not None:
        px, py = parent.winfo_rootx(), parent.winfo_rooty()
        pw, ph = parent.winfo_width(), parent.winfo_height()
    else:
        px, py, pw, ph = 0, 0, win.winfo_screenwidth(), win.winfo_screenheight()
    win.geometry(f"+{px + (pw - w) // 2}+{py + (ph - h) // 3}")


def cy_button(parent, text, cmd, danger=False, width=None):
    base = DRED if not danger else "#3a0010"
    b = tk.Button(parent, text=text, command=cmd, bg=base, fg=TXT, activebackground=RED,
                  activeforeground="#000", relief="flat", bd=0, font=FONT_B, padx=14, pady=6,
                  cursor="hand2", highlightthickness=1, highlightbackground=RED, width=width)
    b.bind("<Enter>", lambda e: b.config(bg=RED, fg="#000"))
    b.bind("<Leave>", lambda e: b.config(bg=base, fg=TXT))
    return b


def cy_entry(parent, show=None, width=34):
    return tk.Entry(parent, show=show, width=width, bg="#1a0008", fg=PINK, insertbackground=CYAN,
                    relief="flat", font=FONT, highlightthickness=1, highlightbackground=DRED,
                    highlightcolor=RED)


def cy_label(parent, text, fg=DIM, font=FONT, bg=None, **kw):
    return tk.Label(parent, text=text, fg=fg, bg=bg or parent["bg"], font=font, **kw)


def msg(parent, title, text, kind="info", ask=False):
    """Themed modal message. Returns True/False (only meaningful when ask=True)."""
    top = parent.winfo_toplevel()
    w = tk.Toplevel(top)
    w.title(title)
    w.configure(bg=BG)
    w.transient(top)
    w.resizable(False, False)
    color = {"error": RED, "alert": RED, "info": CYAN, "warn": PINK}.get(kind, CYAN)
    f = tk.Frame(w, bg=PANEL, highlightbackground=color, highlightthickness=2)
    f.pack(padx=3, pady=3)
    cy_label(f, f"// {title.upper()}", color, FONT_B, bg=PANEL).pack(anchor="w", padx=16, pady=(14, 4))
    cy_label(f, text, TXT, FONT, bg=PANEL, justify="left", wraplength=430).pack(padx=16, pady=8)
    result = [False]

    def done(v):
        result[0] = v
        w.destroy()

    bar = tk.Frame(f, bg=PANEL)
    bar.pack(pady=(4, 14))
    if ask:
        cy_button(bar, "CONFIRM", lambda: done(True), danger=True).pack(side="left", padx=6)
        cy_button(bar, "CANCEL", lambda: done(False)).pack(side="left", padx=6)
    else:
        cy_button(bar, "OK", lambda: done(True)).pack()
    w.bind("<Escape>", lambda e: done(False))
    center(w, top)
    w.wait_visibility()
    w.grab_set()
    top.wait_window(w)
    return result[0]


class FormDialog(tk.Toplevel):
    """fields: list of (key, label, kind, initial). kind: text | secret | multiline | choice:A|B"""

    def __init__(self, parent, title, fields, submit="SAVE", generator=False):
        top = parent.winfo_toplevel()
        super().__init__(top)
        self.result = None
        self.widgets = {}
        self.configure(bg=BG)
        self.title(title)
        self.transient(top)
        self.resizable(False, False)
        f = tk.Frame(self, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        f.pack(padx=3, pady=3)
        cy_label(f, f"// {title.upper()}", RED, FONT_B, bg=PANEL).grid(row=0, column=0, columnspan=2,
                                                                       sticky="w", padx=16, pady=(14, 8))
        for i, (key, label, kind, initial) in enumerate(fields, start=1):
            cy_label(f, label, DIM, bg=PANEL).grid(row=i, column=0, sticky="ne", padx=(16, 8), pady=5)
            if kind.startswith("choice:"):
                var = tk.StringVar(value=initial or kind[7:].split("|")[0])
                w = ttk.Combobox(f, textvariable=var, values=kind[7:].split("|"), state="readonly", width=32)
                w.var = var
            elif kind == "multiline":
                w = tk.Text(f, width=34, height=4, bg="#1a0008", fg=PINK, insertbackground=CYAN,
                            relief="flat", font=FONT, highlightthickness=1, highlightbackground=DRED)
                w.insert("1.0", initial or "")
            else:
                w = cy_entry(f, show="*" if kind == "secret" else None)
                w.insert(0, initial or "")
            w.grid(row=i, column=1, sticky="w", padx=(0, 16), pady=5)
            self.widgets[key] = w
            if key == "secret" and generator:
                row = tk.Frame(f, bg=PANEL)
                row.grid(row=i + 100, column=1, sticky="w")
                cy_button(row, "GENERATE", lambda w=w: (w.delete(0, "end"), w.insert(0, generate_password()),
                                                         w.config(show=""))).pack(side="left", padx=(0, 6))
                cy_button(row, "SHOW/HIDE", lambda w=w: w.config(show="" if w.cget("show") else "*")).pack(side="left")
        bar = tk.Frame(f, bg=PANEL)
        bar.grid(row=500, column=0, columnspan=2, pady=14)
        cy_button(bar, submit, self.ok).pack(side="left", padx=6)
        cy_button(bar, "CANCEL", self.destroy, danger=True).pack(side="left", padx=6)
        self.bind("<Escape>", lambda e: self.destroy())
        center(self, top)
        self.wait_visibility()
        self.grab_set()
        first = next(iter(self.widgets.values()))
        first.focus_set()
        top.wait_window(self)

    def ok(self):
        out = {}
        for k, w in self.widgets.items():
            if isinstance(w, tk.Text):
                out[k] = w.get("1.0", "end").strip()
            elif isinstance(w, ttk.Combobox):
                out[k] = w.var.get()
            else:
                out[k] = w.get()
        self.result = out
        self.destroy()


# ----------------------------------------------------------------------------
# GUI APPLICATION
# ----------------------------------------------------------------------------
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.core = VaultCore()
        self.core.on_alert = self.intrusion_alert
        self.user = None
        self.key = None
        self.idle_job = None
        self.title("CRYPT//VAULT")
        self.configure(bg=BG)
        self.geometry("980x640")
        self.minsize(900, 600)
        self.setup_style()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.show_login() if self.core.has_users() else self.show_setup()

    # ---- style / chrome ---------------------------------------------------
    def setup_style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure(".", background=BG, foreground=TXT, font=FONT)
        st.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TXT,
                     rowheight=26, borderwidth=0)
        st.map("Treeview", background=[("selected", RED)], foreground=[("selected", "#000")])
        st.configure("Treeview.Heading", background="#1a0008", foreground=RED, font=FONT_B, relief="flat")
        st.map("Treeview.Heading", background=[("active", DRED)])
        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background="#14040a", foreground=DIM, padding=(16, 8), font=FONT_B)
        st.map("TNotebook.Tab", background=[("selected", RED)], foreground=[("selected", "#000")])
        st.configure("TCombobox", fieldbackground="#1a0008", background=DRED, foreground=PINK,
                     arrowcolor=RED, selectbackground="#1a0008", selectforeground=PINK)
        st.configure("Vertical.TScrollbar", background=DRED, troughcolor=BG, arrowcolor=RED, borderwidth=0)
        self.option_add("*TCombobox*Listbox.background", "#1a0008")
        self.option_add("*TCombobox*Listbox.foreground", PINK)
        self.option_add("*TCombobox*Listbox.selectBackground", RED)

    def clear(self):
        for w in self.winfo_children():
            w.destroy()

    def glitch_title(self, parent, text, size=26):
        c = tk.Canvas(parent, bg=BG, height=size * 2 + 10, highlightthickness=0)
        c.pack(fill="x", pady=(10, 0))
        c.update_idletasks()

        def draw(event=None):
            c.delete("all")
            x = c.winfo_width() // 2
            y = size + 8
            f = ("Consolas", size, "bold")
            c.create_text(x - 3, y, text=text, fill=CYAN, font=f)
            c.create_text(x + 3, y + 1, text=text, fill=DRED, font=f)
            c.create_text(x, y, text=text, fill=RED, font=f)
            for ly in range(0, size * 2 + 10, 4):                    # scanlines
                c.create_line(0, ly, c.winfo_width(), ly, fill="#000000", stipple="gray25")
        c.bind("<Configure>", draw)
        return c

    # ---- idle logout ---------------------------------------------------------
    def reset_idle(self, event=None):
        if self.idle_job:
            self.after_cancel(self.idle_job)
        if self.user:
            self.idle_job = self.after(IDLE_LOGOUT_SECONDS * 1000, self.idle_logout)

    def idle_logout(self):
        if self.user:
            self.core.log(self.user["username"], "AUTO LOGOUT", "idle timeout")
            self.logout()
            msg(self, "session expired", "Logged out due to inactivity.", "warn")

    # ---- intrusion alert -------------------------------------------------------
    def intrusion_alert(self, message):
        w = tk.Toplevel(self)
        w.title("INTRUSION ALERT")
        w.configure(bg=RED)
        w.attributes("-topmost", True)
        lab_t = tk.Label(w, text="\u26A0  INTRUSION ALERT  \u26A0", bg=RED, fg="#000", font=("Consolas", 20, "bold"))
        lab_t.pack(padx=40, pady=(24, 8))
        lab_m = tk.Label(w, text=message, bg=RED, fg="#000", font=FONT_B, wraplength=460, justify="center")
        lab_m.pack(padx=30, pady=6)
        tk.Button(w, text="ACKNOWLEDGE", command=w.destroy, bg="#000", fg=RED, activebackground="#222",
                  activeforeground=RED, relief="flat", font=FONT_B, padx=20, pady=6).pack(pady=(10, 24))
        center(w, self)
        try:
            self.bell()
        except tk.TclError:
            pass

        def flash(n=0):
            if not w.winfo_exists():
                return
            c = RED if n % 2 == 0 else "#000"
            f = "#000" if n % 2 == 0 else RED
            for x in (w, lab_t, lab_m):
                x.config(bg=c)
            lab_t.config(fg=f)
            lab_m.config(fg=f)
            if n < 11:
                w.after(250, flash, n + 1)
        flash()

    # ---- setup (first run) -------------------------------------------------------
    def show_setup(self):
        self.clear()
        self.glitch_title(self, "CRYPT//VAULT")
        cy_label(self, "FIRST RUN :: CREATE THE ADMIN ACCOUNT", PINK, FONT_B).pack(pady=(4, 14))
        box = tk.Frame(self, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        box.pack(pady=10, ipadx=20, ipady=10)
        e = {}
        for label, key, show in (("ADMIN USERNAME", "u", None), ("PASSWORD", "p", "*"), ("CONFIRM", "c", "*")):
            cy_label(box, label, DIM, bg=PANEL).pack(anchor="w", padx=24, pady=(12, 2))
            e[key] = cy_entry(box, show=show)
            e[key].pack(padx=24)
        cy_label(box, "Rules: 12+ chars, upper, lower, digit, symbol", DIM, ("Consolas", 9), bg=PANEL).pack(pady=(10, 0))
        status = cy_label(box, "", RED, bg=PANEL, wraplength=320)
        status.pack(pady=6)

        def go(event=None):
            try:
                u = e["u"].get().strip()
                if SQLI_RE.search(u):
                    self.core.report_injection("setup-form", "username", u)
                    raise ValidationError("Input rejected.")
                if e["p"].get() != e["c"].get():
                    raise ValidationError("Passwords do not match.")
                self.core.create_user(u, e["p"].get(), "Admin", actor="setup")
            except ValidationError as ex:
                status.config(text=str(ex))
                return
            msg(self, "ready", "Admin account created. Log in to continue.")
            self.show_login()
        cy_button(box, "INITIALIZE", go).pack(pady=(4, 14))
        self.bind("<Return>", go)
        e["u"].focus_set()

    # ---- login -----------------------------------------------------------------------
    def show_login(self):
        self.clear()
        self.unbind_all("<Any-KeyPress>")
        self.unbind_all("<Any-ButtonPress>")
        self.glitch_title(self, "CRYPT//VAULT")
        cy_label(self, "[ SECURE ACCESS TERMINAL ]", PINK, FONT_B).pack(pady=(0, 18))
        box = tk.Frame(self, bg=PANEL, highlightbackground=RED, highlightthickness=2)
        box.pack(pady=10, ipadx=24, ipady=10)
        cy_label(box, "USERNAME", DIM, bg=PANEL).pack(anchor="w", padx=24, pady=(16, 2))
        eu = cy_entry(box)
        eu.pack(padx=24)
        cy_label(box, "PASSWORD", DIM, bg=PANEL).pack(anchor="w", padx=24, pady=(12, 2))
        ep = cy_entry(box, show="*")
        ep.pack(padx=24)
        status = cy_label(box, "", RED, bg=PANEL, wraplength=320)
        status.pack(pady=10)

        def go(event=None):
            st, user, key, message = self.core.authenticate(eu.get().strip(), ep.get())
            if st == "ok":
                self.user, self.key = user, key
                self.show_main()
            else:
                status.config(text=message)
                ep.delete(0, "end")
        cy_button(box, "> AUTHENTICATE", go).pack(pady=(2, 14))
        self.bind("<Return>", go)
        cy_label(self, "all activity is monitored and logged", DRED, ("Consolas", 9)).pack(side="bottom", pady=10)
        eu.focus_set()

    def logout(self):
        if self.user:
            self.core.log(self.user["username"], "LOGOUT", "")
        self.user = self.key = None
        if self.idle_job:
            self.after_cancel(self.idle_job)
        self.show_login()

    def on_close(self):
        if self.user:
            self.core.log(self.user["username"], "LOGOUT", "window closed")
        self.core.close()
        self.destroy()

    # ---- main window ---------------------------------------------------------------------
    def show_main(self):
        self.clear()
        self.unbind("<Return>")
        self.bind_all("<Any-KeyPress>", self.reset_idle)
        self.bind_all("<Any-ButtonPress>", self.reset_idle)
        self.reset_idle()
        is_admin = self.user["role"] == "Admin"

        head = tk.Frame(self, bg=BG)
        head.pack(fill="x", padx=14, pady=(10, 4))
        cy_label(head, "CRYPT//VAULT", RED, ("Consolas", 18, "bold")).pack(side="left")
        cy_button(head, "LOGOUT", self.logout, danger=True).pack(side="right")
        cy_label(head, f"{self.user['username']}  [{self.user['role'].upper()}]", CYAN, FONT_B).pack(side="right", padx=14)

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=14, pady=(4, 14))
        self.build_vault(nb)
        self.build_account(nb)
        if is_admin:
            self.build_users(nb)
            self.build_log(nb, "AUDIT LOG", None)
            self.build_log(nb, "ALERTS", "ALERT")
            self.build_backup(nb)
        if is_admin and self.core.get_log("ALERT", 1):
            n = len(self.core.get_log("ALERT", 1000))
            self.after(300, lambda: msg(self, "security notice",
                                        f"{n} intrusion alert(s) are on record.\nReview the ALERTS tab.", "alert"))

    def tab(self, nb, title):
        f = tk.Frame(nb, bg=BG)
        nb.add(f, text=f" {title} ")
        return f

    def make_tree(self, parent, cols, widths):
        wrap = tk.Frame(parent, bg=BG)
        tree = ttk.Treeview(wrap, columns=[c[0] for c in cols], show="headings", selectmode="browse")
        for (cid, label), wdt in zip(cols, widths):
            tree.heading(cid, text=label)
            tree.column(cid, width=wdt, anchor="w")
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        tree.tag_configure("alert", foreground=RED)
        tree.tag_configure("warn", foreground=PINK)
        return wrap, tree

    # ---- vault tab ---------------------------------------------------------------------------
    def build_vault(self, nb):
        f = self.tab(nb, "VAULT")
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", pady=10, padx=6)
        cy_label(bar, "SEARCH>", CYAN, FONT_B).pack(side="left")
        search = cy_entry(bar, width=26)
        search.pack(side="left", padx=8)
        wrap, tree = self.make_tree(f, [("site", "SITE"), ("login", "LOGIN"), ("created", "CREATED")], [300, 280, 200])
        wrap.pack(fill="both", expand=True, padx=6)

        def refresh(*_):
            tree.delete(*tree.get_children())
            q = search.get()
            if SQLI_RE.search(q):
                self.core.report_injection(self.user["username"], "search", q)
                return
            for r in self.core.list_entries(self.user, q[:60]):
                tree.insert("", "end", iid=str(r["id"]), values=(r["site"], r["login"], r["created"]))
        search.bind("<KeyRelease>", refresh)

        def selected():
            s = tree.selection()
            if not s:
                msg(self, "no selection", "Select an entry first.", "warn")
                return None
            return int(s[0])

        def add():
            d = FormDialog(self, "new entry", [("site", "SITE", "text", ""), ("login", "LOGIN", "text", ""),
                                               ("secret", "PASSWORD", "secret", ""),
                                               ("notes", "NOTES", "multiline", "")], "ADD", generator=True)
            if d.result:
                self.safe(lambda: self.core.add_entry(self.user, self.key, d.result["site"], d.result["login"],
                                                      d.result["secret"], d.result["notes"]),
                          fields=d.result)
                refresh()

        def edit():
            eid = selected()
            if eid is None:
                return
            try:
                cur = self.core.get_entry(self.user, self.key, eid, "EDIT-OPEN")
            except ValidationError as ex:
                msg(self, "error", str(ex), "error")
                return
            d = FormDialog(self, "edit entry", [("site", "SITE", "text", cur["site"]),
                                                ("login", "LOGIN", "text", cur["login"]),
                                                ("secret", "PASSWORD", "secret", cur["secret"]),
                                                ("notes", "NOTES", "multiline", cur["notes"])],
                           "UPDATE", generator=True)
            if d.result:
                self.safe(lambda: self.core.update_entry(self.user, self.key, eid, d.result["site"],
                                                         d.result["login"], d.result["secret"], d.result["notes"]),
                          fields=d.result)
                refresh()

        def reveal():
            eid = selected()
            if eid is None:
                return
            try:
                e = self.core.get_entry(self.user, self.key, eid, "REVEALED")
            except ValidationError as ex:
                msg(self, "error", str(ex), "error")
                return
            msg(self, e["site"], f"LOGIN    : {e['login']}\nPASSWORD : {e['secret']}\nNOTES    : {e['notes'] or '-'}")

        def copy():
            eid = selected()
            if eid is None:
                return
            try:
                e = self.core.get_entry(self.user, self.key, eid, "COPIED")
            except ValidationError as ex:
                msg(self, "error", str(ex), "error")
                return
            self.clipboard_clear()
            self.clipboard_append(e["secret"])
            self.after(CLIPBOARD_CLEAR_SECONDS * 1000, self.clear_clipboard)
            msg(self, "copied", f"Password copied. Clipboard clears in {CLIPBOARD_CLEAR_SECONDS}s.")

        def delete():
            eid = selected()
            if eid is not None and msg(self, "confirm", "Delete this entry permanently?", "warn", ask=True):
                self.core.delete_entry(self.user, eid)
                refresh()

        btns = tk.Frame(f, bg=BG)
        btns.pack(fill="x", pady=10, padx=6)
        for text, cmd, danger in (("+ ADD", add, False), ("EDIT", edit, False), ("REVEAL", reveal, False),
                                  ("COPY PASS", copy, False), ("DELETE", delete, True)):
            cy_button(btns, text, cmd, danger).pack(side="left", padx=4)
        refresh()

    def clear_clipboard(self):
        try:
            self.clipboard_clear()
            self.clipboard_append("")
        except tk.TclError:
            pass

    def safe(self, fn, fields=None):
        """Run a core call; show validation errors and report SQLi attempts."""
        try:
            fn()
        except ValidationError as ex:
            if "blocked SQL" in str(ex) and fields:
                for k, v in fields.items():
                    if k in ("site", "login") and SQLI_RE.search(v):
                        self.core.report_injection(self.user["username"], k, v)
            msg(self, "rejected", str(ex), "error")

    # ---- account tab ----------------------------------------------------------------------------------
    def build_account(self, nb):
        f = self.tab(nb, "MY ACCOUNT")
        cy_label(f, "CHANGE MASTER PASSWORD", RED, FONT_B).pack(anchor="w", padx=20, pady=(20, 4))
        cy_label(f, "Your whole vault is re-encrypted under the new password.", DIM).pack(anchor="w", padx=20, pady=(0, 10))

        def change():
            d = FormDialog(self, "change password", [("old", "CURRENT", "secret", ""), ("new", "NEW", "secret", ""),
                                                     ("con", "CONFIRM", "secret", "")], "CHANGE")
            if not d.result:
                return
            try:
                if d.result["new"] != d.result["con"]:
                    raise ValidationError("New passwords do not match.")
                self.key = self.core.change_password(self.user, d.result["old"], d.result["new"], self.key)
                msg(self, "done", "Password changed. Vault re-encrypted.")
            except ValidationError as ex:
                msg(self, "rejected", str(ex), "error")
        cy_button(f, "CHANGE PASSWORD", change).pack(anchor="w", padx=20)
        info = (f"\nUSER     : {self.user['username']}\nROLE     : {self.user['role']}\n"
                f"CREATED  : {self.user['created']}\n\nSECURITY\n"
                f"  login hash : PBKDF2-SHA256 x{PBKDF2_ITERATIONS:,} + salt\n"
                f"  vault key  : scrypt -> AES-256-GCM\n"
                f"  lockout    : {MAX_FAILED_ATTEMPTS} fails = {LOCKOUT_SECONDS // 60} min\n"
                f"  idle logout: {IDLE_LOGOUT_SECONDS // 60} min")
        cy_label(f, info, CYAN, justify="left").pack(anchor="w", padx=20, pady=20)

    # ---- users tab (admin) ------------------------------------------------------------------------------
    def build_users(self, nb):
        f = self.tab(nb, "USERS")
        wrap, tree = self.make_tree(f, [("u", "USERNAME"), ("r", "ROLE"), ("f", "FAILED"), ("s", "STATUS"),
                                        ("c", "CREATED")], [200, 100, 80, 220, 200])
        wrap.pack(fill="both", expand=True, padx=6, pady=10)

        def refresh():
            tree.delete(*tree.get_children())
            for u in self.core.list_users():
                locked = u["locked_until"] > time.time()
                tree.insert("", "end", iid=str(u["id"]), tags=("alert",) if locked else (),
                            values=(u["username"], u["role"], u["failed"],
                                    "LOCKED" if locked else "active", u["created"]))

        def add():
            d = FormDialog(self, "new user", [("u", "USERNAME", "text", ""), ("p", "PASSWORD", "secret", ""),
                                              ("r", "ROLE", "choice:Staff|Admin", "Staff")], "CREATE")
            if not d.result:
                return
            try:
                if SQLI_RE.search(d.result["u"]):
                    self.core.report_injection(self.user["username"], "new username", d.result["u"])
                    raise ValidationError("Input rejected.")
                self.core.create_user(d.result["u"].strip(), d.result["p"], d.result["r"], self.user["username"])
            except ValidationError as ex:
                msg(self, "rejected", str(ex), "error")
            refresh()

        def sel():
            s = tree.selection()
            if not s:
                msg(self, "no selection", "Select a user first.", "warn")
                return None
            return int(s[0])

        def unlock():
            uid = sel()
            if uid:
                self.core.unlock_user(uid, self.user["username"])
                refresh()

        def delete():
            uid = sel()
            if not uid:
                return
            if uid == self.user["id"]:
                msg(self, "denied", "You cannot delete your own account.", "error")
                return
            if msg(self, "confirm", "Delete this user AND all of their vault entries?", "warn", ask=True):
                try:
                    self.core.delete_user(uid, self.user["username"])
                except ValidationError as ex:
                    msg(self, "denied", str(ex), "error")
                refresh()

        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(0, 10))
        cy_button(bar, "+ NEW USER", add).pack(side="left", padx=4)
        cy_button(bar, "UNLOCK", unlock).pack(side="left", padx=4)
        cy_button(bar, "DELETE", delete, True).pack(side="left", padx=4)
        cy_button(bar, "REFRESH", refresh).pack(side="left", padx=4)
        refresh()

    # ---- log / alert tabs (admin) -------------------------------------------------------------------------
    def build_log(self, nb, title, severity):
        f = self.tab(nb, title)
        wrap, tree = self.make_tree(f, [("t", "TIME"), ("u", "USER"), ("a", "ACTION"), ("d", "DETAILS"),
                                        ("s", "LEVEL")], [150, 120, 190, 380, 70])
        wrap.pack(fill="both", expand=True, padx=6, pady=10)

        def refresh():
            tree.delete(*tree.get_children())
            for r in self.core.get_log(severity):
                tag = {"ALERT": "alert", "WARN": "warn"}.get(r["severity"], "")
                tree.insert("", "end", tags=(tag,) if tag else (),
                            values=(r["ts"], r["username"], r["action"], r["details"], r["severity"]))
        bar = tk.Frame(f, bg=BG)
        bar.pack(fill="x", padx=6, pady=(0, 10))
        cy_button(bar, "REFRESH", refresh).pack(side="left")
        refresh()

    # ---- backup tab (admin) ----------------------------------------------------------------------------------
    def build_backup(self, nb):
        f = self.tab(nb, "BACKUP")
        cy_label(f, "ENCRYPTED BACKUP / RESTORE", RED, FONT_B).pack(anchor="w", padx=20, pady=(20, 4))
        cy_label(f, "Backups are sealed with AES-256-GCM using a passphrase you choose.\n"
                    "Restoring REPLACES the current database and logs everyone out.",
                 DIM, justify="left").pack(anchor="w", padx=20, pady=(0, 14))

        def do_backup():
            d = FormDialog(self, "backup passphrase", [("p", "PASSPHRASE", "secret", ""),
                                                       ("c", "CONFIRM", "secret", "")], "NEXT")
            if not d.result:
                return
            if d.result["p"] != d.result["c"]:
                msg(self, "rejected", "Passphrases do not match.", "error")
                return
            name = f"cryptvault_{datetime.now():%Y%m%d_%H%M%S}.cvbak"
            dest = filedialog.asksaveasfilename(defaultextension=".cvbak", initialfile=name,
                                                filetypes=[("CryptVault backup", "*.cvbak")])
            if not dest:
                return
            try:
                self.core.backup(dest, d.result["p"], self.user["username"])
                msg(self, "backup complete", f"Saved:\n{dest}")
            except (ValidationError, OSError) as ex:
                msg(self, "failed", str(ex), "error")

        def do_restore():
            src = filedialog.askopenfilename(filetypes=[("CryptVault backup", "*.cvbak"), ("All", "*.*")])
            if not src:
                return
            d = FormDialog(self, "backup passphrase", [("p", "PASSPHRASE", "secret", "")], "RESTORE")
            if not d.result:
                return
            if not msg(self, "confirm restore", "This overwrites ALL current data. Continue?", "warn", ask=True):
                return
            try:
                self.core.restore(src, d.result["p"], self.user["username"])
            except (ValidationError, OSError) as ex:
                msg(self, "failed", str(ex), "error")
                return
            self.user = self.key = None
            self.show_login()
            msg(self, "restored", "Database restored. Please log in again.")

        row = tk.Frame(f, bg=BG)
        row.pack(anchor="w", padx=20)
        cy_button(row, "CREATE BACKUP", do_backup).pack(side="left", padx=(0, 8))
        cy_button(row, "RESTORE BACKUP", do_restore, True).pack(side="left")


if __name__ == "__main__":
    App().mainloop()
