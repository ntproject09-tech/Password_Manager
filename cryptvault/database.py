"""VaultCore: SQLite storage, login/lockout, audit log, alerts, vault entries, backup/restore."""

from collections import deque
from datetime import datetime
import hashlib
import hmac
import os
import sqlite3
import tempfile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import BACKUP_MAGIC, BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW, DB_PATH, LOCKOUT_SECONDS, MAX_FAILED_ATTEMPTS
from .validation import SQLI_RE, USERNAME_RE, ValidationError, clean_text, password_problems
from .security import aes_decrypt, aes_encrypt, derive_vault_key, hash_password


class VaultCore:
    def __init__(self, path=DB_PATH):
        self.path = path
        self.on_alert = None                     # callback(message) set by the GUI
        self.recent_failures = deque()
        self.connect()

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

    def register_user(self, username, password):
        """Public self-registration. The role is ALWAYS Staff, never Admin."""
        self.create_user(username, password, "Staff", actor="self-registration")
        self.log(username, "USER REGISTERED", "new Staff account (self-registration)")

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
