"""Core security helpers for password hashing, input allowlisting, and field encryption."""

import re
from urllib.parse import urlparse

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

COURSES = (
    "BSc Computer Science",
    "BSc Cyber Security",
    "BSc Games Design",
    "BA Business Management",
    "BSc Psychology",
    "LLB Law",
    "MSc Data Science",
    "Other",
)
CATEGORIES = ("Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other")
STATUSES = ("New", "In Progress", "Awaiting Student", "Closed")
PRIORITIES = ("Low", "Normal", "High", "Urgent")

NAME_RE = re.compile(r"^[^\W\d_](?:[^\W\d_]|[ '\-.])+$")
STUDENT_ID_RE = re.compile(r"^\d{6,10}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

ph = PasswordHasher()
DUMMY_HASH = ph.hash("not-a-real-password")


def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return ph.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_problems(password: str) -> list[str]:
    issues = []
    if len(password) < 12:
        issues.append("at least 12 characters")
    if len(password) > 128:
        issues.append("no more than 128 characters")
    if not re.search(r"[a-z]", password):
        issues.append("a lower-case letter")
    if not re.search(r"[A-Z]", password):
        issues.append("an upper-case letter")
    if not re.search(r"\d", password):
        issues.append("a number")
    return issues


def clean_text(value: str | None) -> str:
    return CONTROL_CHARS.sub("", value or "").strip()


def validate_registration(form) -> tuple[dict[str, str], list[str]]:
    cleaned = {
        "full_name": clean_text(form.get("full_name")),
        "student_id": (form.get("student_id") or "").strip(),
        "email": (form.get("email") or "").strip().lower(),
        "course": form.get("course") or "",
    }
    raw_password = form.get("password") or ""
    confirm_password = form.get("confirm_password") or ""
    errors = []

    if not (2 <= len(cleaned["full_name"]) <= 100 and NAME_RE.match(cleaned["full_name"])):
        errors.append("Enter your full name using letters, spaces, hyphens and apostrophes only.")
    if not STUDENT_ID_RE.match(cleaned["student_id"]):
        errors.append("Student ID should be 6 to 10 digits.")
    if len(cleaned["email"]) > 254 or not EMAIL_RE.match(cleaned["email"]):
        errors.append("Enter a valid email address.")
    if cleaned["course"] not in COURSES:
        errors.append("Please choose your course.")

    missing_rules = password_problems(raw_password)
    if missing_rules:
        errors.append("Your password needs: " + ", ".join(missing_rules) + ".")
    if raw_password != confirm_password:
        errors.append("Passwords do not match.")

    return cleaned, errors


def validate_case(form, require_consent: bool) -> tuple[dict[str, str], list[str]]:
    cleaned = {
        "category": form.get("category") or "",
        "description": clean_text(form.get("description")),
    }
    errors = []

    if cleaned["category"] not in CATEGORIES:
        errors.append("Please choose a category.")
    if not (20 <= len(cleaned["description"]) <= 3000):
        errors.append("Please write between 20 and 3000 characters.")
    if require_consent and not form.get("consent"):
        errors.append("Please confirm that staff will read your request.")

    return cleaned, errors


def is_safe_next(target: str | None) -> bool:
    if not target or "\\" in target:
        return False
    parsed = urlparse(target)
    return (
        not parsed.scheme
        and not parsed.netloc
        and target.startswith("/")
        and not target.startswith("//")
    )


def _get_cipher() -> Fernet:
    return Fernet(current_app.config["FIELD_ENCRYPTION_KEY"])


def encrypt_text(text: str) -> bytes:
    return _get_cipher().encrypt(text.encode("utf-8"))


def decrypt_text(token: bytes | str) -> str:
    raw_token = token.encode("utf-8") if isinstance(token, str) else bytes(token)
    try:
        return _get_cipher().decrypt(raw_token).decode("utf-8")
    except InvalidToken:
        return "[This content could not be decrypted]"