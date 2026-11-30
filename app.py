"""Flask application factory, security middleware, and role-partitioned routes."""

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from cryptography.fernet import Fernet
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from flask_wtf.csrf import CSRFError, CSRFProtect

import database as db
import security
from security import CATEGORIES, PRIORITIES, STATUSES

DUPLICATE_MESSAGE = "An account with that email or student ID already exists."
LOGIN_FAILED_MESSAGE = "We couldn't log you in. Check your details or try again later."
PRIORITY_RANK = {"Urgent": 0, "High": 1, "Normal": 2, "Low": 3}


def db_now() -> datetime:
    return datetime.now(timezone.utc)


def roles_required(*allowed_roles: str):
    """Restrict access to authenticated users whose role matches allowed_roles."""

    def decorator(view_func):
        @wraps(view_func)
        def wrapper(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login", next=request.path))
            if g.user["role"] not in allowed_roles:
                abort(403)
            return view_func(*args, **kwargs)

        return wrapper

    return decorator


def authenticate(email: str, password: str, max_failures: int, lock_minutes: int):
    """Verify credentials and return (user_row, status_reason)."""
    if len(password) > 128:
        return None, "bad_input"

    account = db.get_user_by_email(email)
    if account is None:
        security.verify_password(security.DUMMY_HASH, password)
        return None, "unknown_user"

    if account["locked_until"] and account["locked_until"] > db.now_text():
        return None, "locked"

    if not security.verify_password(account["password_hash"], password):
        db.record_failed_login(account, max_failures, lock_minutes)
        return None, "bad_password"

    if not account["is_active"]:
        return None, "disabled"

    db.record_successful_login(account["id"])
    return account, "ok"


def status_counts(extra_filter: dict | None = None) -> dict[str, int]:
    """Count active (non-archived) support cases grouped by workflow status."""
    totals = {status: 0 for status in STATUSES}
    query_filter = {"is_archived": False, **(extra_filter or {})}
    for doc in db.cases().find(query_filter, {"status": 1}):
        totals[doc["status"]] += 1
    return totals


def _validate_runtime_secrets(config: dict) -> None:
    if not config.get("SECRET_KEY"):
        raise RuntimeError(
            'SECRET_KEY is not set. See .env.example (python -c "import secrets; print(secrets.token_hex(32))").'
        )
    try:
        Fernet(config.get("FIELD_ENCRYPTION_KEY") or "")
    except (ValueError, TypeError) as exc:
        raise RuntimeError("FIELD_ENCRYPTION_KEY is missing or invalid. See .env.example.") from exc


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.getenv("SECRET_KEY"),
        FIELD_ENCRYPTION_KEY=os.getenv("FIELD_ENCRYPTION_KEY"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.getenv("FLASK_ENV") == "production",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=1024 * 1024,
        MAX_FAILED_LOGINS=5,
        LOCKOUT_MINUTES=15,
    )
    if test_config:
        app.config.update(test_config)

    _validate_runtime_secrets(app.config)

    CSRFProtect(app)
    db.init_sqlite()
    db.init_mongo()

    @app.before_request
    def load_current_user():
        g.user = None
        user_id = session.get("user_id")
        if user_id is not None:
            record = db.get_user_by_id(user_id)
            if record and record["is_active"]:
                g.user = record
            else:
                session.clear()

    @app.context_processor
    def inject_user():
        return {"user": g.get("user")}

    @app.template_filter("fmt_dt")
    def fmt_dt(value):
        return value.strftime("%d %b %Y, %H:%M") if hasattr(value, "strftime") else value

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'self'"
        )
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

    def render_error(status_code: int, message: str):
        return render_template("error.html", code=status_code, message=message), status_code

    app.register_error_handler(403, lambda _: render_error(403, "You don't have permission to view this page."))
    app.register_error_handler(404, lambda _: render_error(404, "We couldn't find that page."))
    app.register_error_handler(500, lambda _: render_error(500, "Something went wrong on our side."))
    app.register_error_handler(
        CSRFError, lambda _: render_error(400, "Your form expired. Please go back, refresh and try again.")
    )

    @app.route("/")
    def home():
        return render_template("home.html")

    @app.route("/api/db-status")
    def db_status():
        return {"sqlite": db.check_sqlite(), "mongodb": db.check_mongo()}

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if g.user:
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            cleaned, errors = security.validate_registration(request.form)
            new_user_id = None

            if not errors and (
                db.get_user_by_email(cleaned["email"]) or db.student_number_exists(cleaned["student_id"])
            ):
                errors.append(DUPLICATE_MESSAGE)

            if not errors:
                try:
                    new_user_id = db.create_user(
                        cleaned["full_name"],
                        cleaned["email"],
                        security.hash_password(request.form["password"]),
                        role="student",
                        student_id=cleaned["student_id"],
                        course=cleaned["course"],
                    )
                except sqlite3.IntegrityError:
                    errors.append(DUPLICATE_MESSAGE)

            if errors:
                for msg in errors:
                    flash(msg, "error")
                return render_template("register.html", form=cleaned, courses=security.COURSES)

            db.log_event("user_registered", user={"id": new_user_id, "role": "student"})
            flash("Your account has been created. Please log in.", "success")
            return redirect(url_for("login"))

        return render_template("register.html", form={}, courses=security.COURSES)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))

        submitted_email = ""
        if request.method == "POST":
            submitted_email = (request.form.get("email") or "").strip().lower()
            account, reason = authenticate(
                submitted_email,
                request.form.get("password") or "",
                app.config["MAX_FAILED_LOGINS"],
                app.config["LOCKOUT_MINUTES"],
            )
            if account is None:
                db.log_event("login_failed", details=f"reason={reason}")
                flash(LOGIN_FAILED_MESSAGE, "error")
                return render_template("login.html", email=submitted_email)

            session.clear()
            session["user_id"] = account["id"]
            session.permanent = True
            db.log_event("login_success", user=account)

            next_url = request.args.get("next")
            return redirect(next_url if security.is_safe_next(next_url) else url_for("dashboard"))

        return render_template("login.html", email=submitted_email)

    @app.route("/logout", methods=["POST"])
    @roles_required("student", "staff", "admin")
    def logout():
        db.log_event("logout")
        session.clear()
        flash("You've been logged out.", "success")
        return redirect(url_for("home"))

    @app.route("/dashboard")
    @roles_required("student", "staff", "admin")
    def dashboard():
        current_role = g.user["role"]
        if current_role == "student":
            context = {"counts": status_counts({"student_id": g.user["id"]})}
        elif current_role == "staff":
            active_filter = {"is_archived": False, "status": {"$ne": "Closed"}}
            context = {
                "counts": status_counts(),
                "mine": db.cases().count_documents({**active_filter, "assigned_to_id": g.user["id"]}),
                "unassigned": db.cases().count_documents({**active_filter, "assigned_to_id": None}),
            }
        else:
            role_rows = db.query("SELECT role, COUNT(*) AS n FROM users GROUP BY role")
            context = {
                "by_role": {row["role"]: row["n"] for row in role_rows},
                "counts": status_counts(),
                "recent": list(db.audit_collection().find().sort("timestamp", -1).limit(6)),
            }
        return render_template("dashboard.html", **context)

    def _get_student_case(reference: str) -> dict:
        record = db.cases().find_one(
            {"reference": reference, "student_id": g.user["id"], "is_archived": False},
            {"notes": 0},
        )
        if record is None:
            abort(404)
        record["description"] = security.decrypt_text(record.pop("description_enc"))
        return record

    @app.route("/cases")
    @roles_required("student")
    def my_cases():
        cursor = db.cases().find(
            {"student_id": g.user["id"], "is_archived": False},
            {"description_enc": 0, "notes": 0},
        ).sort("updated_at", -1)
        return render_template("cases.html", cases=list(cursor), staff_view=False)

    @app.route("/cases/new", methods=["GET", "POST"])
    @roles_required("student")
    def new_case():
        if request.method == "POST":
            cleaned, errors = security.validate_case(request.form, require_consent=True)
            if errors:
                for msg in errors:
                    flash(msg, "error")
                return render_template("case_form.html", form=cleaned, categories=CATEGORIES, editing=False)

            ciphertext = security.encrypt_text(cleaned["description"])
            reference = db.create_case(g.user, cleaned["category"], ciphertext)
            db.log_event("case_created", details=f"reference={reference}")
            flash(f"Your request {reference} has been submitted. We'll be in touch soon.", "success")
            return redirect(url_for("view_case", reference=reference))

        return render_template("case_form.html", form={}, categories=CATEGORIES, editing=False)

    @app.route("/cases/<reference>")
    @roles_required("student")
    def view_case(reference: str):
        return render_template("case_detail.html", case=_get_student_case(reference), staff_view=False)

    @app.route("/cases/<reference>/edit", methods=["GET", "POST"])
    @roles_required("student")
    def edit_case(reference: str):
        case_doc = _get_student_case(reference)
        if case_doc["status"] != "New":
            flash("This request is already being handled, so it can't be edited. Please contact support.", "error")
            return redirect(url_for("view_case", reference=reference))

        if request.method == "POST":
            cleaned, errors = security.validate_case(request.form, require_consent=False)
            if errors:
                for msg in errors:
                    flash(msg, "error")
                return render_template("case_form.html", form=cleaned, categories=CATEGORIES, editing=True, case=case_doc)

            db.cases().update_one(
                {"reference": reference, "student_id": g.user["id"], "status": "New", "is_archived": False},
                {
                    "$set": {
                        "category": cleaned["category"],
                        "description_enc": security.encrypt_text(cleaned["description"]),
                        "updated_at": db_now(),
                    }
                },
            )
            db.log_event("case_edited", details=f"reference={reference}")
            flash("Your request has been updated.", "success")
            return redirect(url_for("view_case", reference=reference))

        return render_template("case_form.html", form=case_doc, categories=CATEGORIES, editing=True, case=case_doc)

    @app.route("/cases/<reference>/withdraw", methods=["POST"])
    @roles_required("student")
    def withdraw_case(reference: str):
        case_doc = _get_student_case(reference)
        outcome = db.cases().update_one(
            {"reference": reference, "student_id": g.user["id"], "status": "New", "is_archived": False},
            {"$set": {"is_archived": True, "updated_at": db_now()}},
        )
        if outcome.modified_count:
            db.log_event("case_withdrawn", details=f"reference={reference}")
            flash("Your request has been withdrawn.", "success")
            return redirect(url_for("my_cases"))

        flash("This request is already being handled, so it can't be withdrawn. Please contact support.", "error")
        return redirect(url_for("view_case", reference=case_doc["reference"]))

    @app.route("/staff/cases")
    @roles_required("staff")
    def staff_queue():
        status_filter = request.args.get("status", "")
        category_filter = request.args.get("category", "")
        view_mode = request.args.get("view", "all")

        mongo_filter: dict = {"is_archived": False}
        if status_filter in STATUSES:
            mongo_filter["status"] = status_filter
        if category_filter in CATEGORIES:
            mongo_filter["category"] = category_filter
        if view_mode == "mine":
            mongo_filter["assigned_to_id"] = g.user["id"]
        elif view_mode == "unassigned":
            mongo_filter["assigned_to_id"] = None

        records = list(db.cases().find(mongo_filter, {"description_enc": 0, "notes": 0}).limit(200))
        records.sort(key=lambda item: item["updated_at"], reverse=True)
        records.sort(key=lambda item: PRIORITY_RANK.get(item["priority"], 4))

        return render_template(
            "cases.html",
            cases=records,
            staff_view=True,
            statuses=STATUSES,
            categories=CATEGORIES,
            filters={"status": status_filter, "category": category_filter, "view": view_mode},
        )

    def _get_staff_case(reference: str) -> dict:
        record = db.cases().find_one({"reference": reference, "is_archived": False})
        if record is None:
            abort(404)
        return record

    @app.route("/staff/cases/<reference>")
    @roles_required("staff")
    def staff_case(reference: str):
        case_doc = _get_staff_case(reference)
        db.log_event("case_viewed_by_staff", details=f"reference={reference}")
        case_doc["description"] = security.decrypt_text(case_doc.pop("description_enc"))
        decrypted_notes = [
            {**entry, "text": security.decrypt_text(entry["text_enc"])}
            for entry in case_doc.pop("notes")
        ]
        return render_template(
            "case_detail.html",
            case=case_doc,
            notes=decrypted_notes,
            staff_view=True,
            staff_list=db.list_staff(),
            statuses=STATUSES,
            priorities=PRIORITIES,
        )

    @app.route("/staff/cases/<reference>/update", methods=["POST"])
    @roles_required("staff")
    def update_case(reference: str):
        _get_staff_case(reference)
        new_status = request.form.get("status", "")
        new_priority = request.form.get("priority", "")
        assignee_id = request.form.get("assigned", "")

        active_staff = {str(member["id"]): member for member in db.list_staff()}
        if (
            new_status not in STATUSES
            or new_priority not in PRIORITIES
            or (assignee_id and assignee_id not in active_staff)
        ):
            flash("We couldn't update the case. Please check the values and try again.", "error")
            return redirect(url_for("staff_case", reference=reference))

        assigned_member = active_staff.get(assignee_id)
        db.cases().update_one(
            {"reference": reference, "is_archived": False},
            {
                "$set": {
                    "status": new_status,
                    "priority": new_priority,
                    "assigned_to_id": assigned_member["id"] if assigned_member else None,
                    "assigned_to_name": assigned_member["full_name"] if assigned_member else None,
                    "updated_at": db_now(),
                }
            },
        )
        db.log_event("case_updated", details=f"reference={reference}; status={new_status}; priority={new_priority}")
        flash("Case updated.", "success")
        return redirect(url_for("staff_case", reference=reference))

    @app.route("/staff/cases/<reference>/notes", methods=["POST"])
    @roles_required("staff")
    def add_note(reference: str):
        _get_staff_case(reference)
        note_text = security.clean_text(request.form.get("note"))
        if not (1 <= len(note_text) <= 2000):
            flash("Please write a note (up to 2000 characters).", "error")
        else:
            note_payload = {
                "author_name": g.user["full_name"],
                "text_enc": security.encrypt_text(note_text),
                "created_at": db_now(),
            }
            db.cases().update_one(
                {"reference": reference},
                {"$push": {"notes": note_payload}, "$set": {"updated_at": db_now()}},
            )
            db.log_event("note_added", details=f"reference={reference}")
            flash("Note added.", "success")
        return redirect(url_for("staff_case", reference=reference))

    @app.route("/staff/cases/<reference>/archive", methods=["POST"])
    @roles_required("staff")
    def archive_case(reference: str):
        _get_staff_case(reference)
        outcome = db.cases().update_one(
            {"reference": reference, "status": "Closed", "is_archived": False},
            {"$set": {"is_archived": True, "updated_at": db_now()}},
        )
        if outcome.modified_count:
            db.log_event("case_archived", details=f"reference={reference}")
            flash("Case archived.", "success")
            return redirect(url_for("staff_queue"))

        flash("Only closed cases can be archived.", "error")
        return redirect(url_for("staff_case", reference=reference))

    @app.route("/admin/users")
    @roles_required("admin")
    def admin_users():
        return render_template("admin_users.html", people=db.list_users(), now=db.now_text())

    @app.route("/admin/users/<int:user_id>/toggle", methods=["POST"])
    @roles_required("admin")
    def toggle_user(user_id: int):
        target_account = db.get_user_by_id(user_id)
        if target_account is None:
            abort(404)
        if target_account["id"] == g.user["id"]:
            flash("You can't disable your own account.", "error")
        else:
            should_enable = not target_account["is_active"]
            db.set_user_active(user_id, should_enable)
            db.log_event("user_enabled" if should_enable else "user_disabled", details=f"user_id={user_id}")
            flash("Account enabled." if should_enable else "Account disabled.", "success")
        return redirect(url_for("admin_users"))

    @app.route("/admin/audit")
    @roles_required("admin")
    def audit_log():
        events = list(db.audit_collection().find().sort("timestamp", -1).limit(100))
        return render_template("audit_log.html", events=events)

    return app


if __name__ == "__main__":
    create_app().run(debug=os.getenv("FLASK_ENV") == "development", port=5001)