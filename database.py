"""Data persistence layer: SQLite for user accounts and MongoDB for cases and audit trails."""

import os
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone

import certifi
from dotenv import load_dotenv
from flask import g, has_request_context, request
from pymongo import MongoClient, ReturnDocument

load_dotenv()

MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "support_cms")
TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

mongo_client = MongoClient(
    MONGO_URI,
    serverSelectionTimeoutMS=5000,
    tlsCAFile=certifi.where(),
)


def now_text() -> str:
    return datetime.now(timezone.utc).strftime(TIME_FORMAT)


def get_sqlite() -> sqlite3.Connection:
    db_path = os.getenv("SQLITE_PATH", "instance/app.db")
    os.makedirs(os.path.dirname(db_path) or ".", exist_ok=True)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    return connection


def query(sql: str, params=(), one: bool = False):
    with closing(get_sqlite()) as connection:
        records = connection.execute(sql, params).fetchall()
    if one:
        return records[0] if records else None
    return records


def execute(sql: str, params=()):
    with closing(get_sqlite()) as connection:
        with connection:
            return connection.execute(sql, params).lastrowid


def init_sqlite() -> None:
    schema = """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id TEXT UNIQUE,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            course TEXT,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('student', 'staff', 'admin')),
            is_active INTEGER NOT NULL DEFAULT 1,
            failed_logins INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            last_login_at TEXT
        )
    """
    execute(schema)


def get_user_by_email(email: str):
    return query("SELECT * FROM users WHERE email = ?", (email,), one=True)


def get_user_by_id(user_id: int):
    return query("SELECT * FROM users WHERE id = ?", (user_id,), one=True)


def student_number_exists(student_id: str) -> bool:
    row = query("SELECT 1 FROM users WHERE student_id = ?", (student_id,), one=True)
    return row is not None


def create_user(full_name: str, email: str, password_hash: str, role: str = "student", student_id=None, course=None):
    sql = (
        "INSERT INTO users (student_id, full_name, email, course, password_hash, role) "
        "VALUES (?, ?, ?, ?, ?, ?)"
    )
    return execute(sql, (student_id, full_name, email.lower(), course, password_hash, role))


def list_users():
    sql = (
        "SELECT id, full_name, email, role, student_id, is_active, locked_until, last_login_at "
        "FROM users ORDER BY role, full_name"
    )
    return query(sql)


def list_staff():
    sql = "SELECT id, full_name FROM users WHERE role = 'staff' AND is_active = 1 ORDER BY full_name"
    return query(sql)


def set_user_active(user_id: int, active: bool) -> None:
    sql = "UPDATE users SET is_active = ?, failed_logins = 0, locked_until = NULL WHERE id = ?"
    execute(sql, (1 if active else 0, user_id))


def record_failed_login(user, max_failures: int, lock_minutes: int) -> None:
    attempt_count = user["failed_logins"] + 1
    if attempt_count >= max_failures:
        unlock_time = (datetime.now(timezone.utc) + timedelta(minutes=lock_minutes)).strftime(TIME_FORMAT)
        execute(
            "UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?",
            (unlock_time, user["id"]),
        )
    else:
        execute("UPDATE users SET failed_logins = ? WHERE id = ?", (attempt_count, user["id"]))


def record_successful_login(user_id: int) -> None:
    execute(
        "UPDATE users SET failed_logins = 0, locked_until = NULL, last_login_at = ? WHERE id = ?",
        (now_text(), user_id),
    )


def get_mongo_db():
    return mongo_client[MONGO_DB_NAME]


def cases():
    return get_mongo_db()["cases"]


def audit_collection():
    return get_mongo_db()["audit_log"]


def init_mongo() -> None:
    try:
        cases().create_index("reference", unique=True)
        cases().create_index("student_id")
        audit_collection().create_index("timestamp")
    except Exception as exc:
        print("MongoDB index setup skipped:", exc)


def next_reference() -> str:
    counter_doc = get_mongo_db()["counters"].find_one_and_update(
        {"_id": "case_reference"},
        {"$inc": {"seq": 1}},
        upsert=True,
        return_document=ReturnDocument.AFTER,
    )
    year = datetime.now(timezone.utc).year
    return f"SSR-{year}-{counter_doc['seq']:04d}"


def create_case(student, category: str, description_enc: bytes) -> str:
    ref_code = next_reference()
    timestamp = datetime.now(timezone.utc)
    document = {
        "reference": ref_code,
        "student_id": student["id"],
        "student_name": student["full_name"],
        "student_number": student["student_id"],
        "student_course": student["course"],
        "category": category,
        "description_enc": description_enc,
        "status": "New",
        "priority": "Normal",
        "assigned_to_id": None,
        "assigned_to_name": None,
        "notes": [],
        "submitted_at": timestamp,
        "updated_at": timestamp,
        "is_archived": False,
    }
    cases().insert_one(document)
    return ref_code


def log_event(action: str, user=None, details=None) -> None:
    try:
        actor = user or (g.get("user") if has_request_context() else None)
        entry = {
            "timestamp": datetime.now(timezone.utc),
            "action": action,
            "actor_id": actor["id"] if actor else None,
            "actor_role": actor["role"] if actor else None,
            "ip_address": request.remote_addr if has_request_context() else None,
            "details": details,
        }
        audit_collection().insert_one(entry)
    except Exception as exc:
        print("AUDIT LOG ERROR:", exc)


def check_sqlite() -> str:
    try:
        query("SELECT 1")
        return "connected"
    except Exception as exc:
        print("SQLite error:", exc)
        return "failed"


def check_mongo() -> str:
    try:
        mongo_client.admin.command("ping")
        return "connected"
    except Exception as exc:
        print("MongoDB error:", exc)
        return "failed"