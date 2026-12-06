"""Input validation, SQL-injection patterns and the password policy."""

import re
import secrets
import string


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
