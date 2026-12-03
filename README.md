# Student Support Case Management System

COM7033 Secure Software Development, Assessment 1.

A Flask web app for a university Student Support Service. Students submit support requests
(wellbeing, academic, financial, disability, accommodation) and staff work through them. The
idea is to replace the email and spreadsheet process, which had weak security, no audit trail
and no consistent way of handling cases.

## Roles

| Role | What they can do |
|---|---|
| **Student** | Register, log in, submit a request, check its status, edit or withdraw it while it is still *New* |
| **Staff** | View the case queue (filter by view, status or category), read cases, assign them, change status and priority, add internal notes, archive closed cases |
| **Admin** | See user and case counts, enable or disable accounts (this also clears lockouts), read the audit log. **Cannot read case content** |

Staff and admin accounts can't be self-registered. They are created from the command line.

## Tech

Python, Flask, SQLite for user accounts, MongoDB Atlas for cases and the audit log, Argon2
for passwords, Fernet (from `cryptography`) for field encryption, and pytest.

## Setup

1. Create and activate a virtual environment.
   - Windows: `python -m venv venv`, then `venv\Scripts\activate`
   - Mac/Linux: `python3 -m venv venv`, then `source venv/bin/activate`
2. Run `pip install -r requirements.txt`.
3. Copy `.env.example` to `.env` and fill it in. **Never commit `.env`.**
   - Secret key: `python -c "import secrets; print(secrets.token_hex(32))"`
   - Encryption key: `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`
   - **Back up the encryption key.** If you lose it, the encrypted case data is gone for good.
   - `MONGO_URI` is your Atlas connection string, or `mongodb://localhost:27017` if you run Mongo locally.
4. Create the staff and admin accounts:
   ```
   python create_user.py --role admin
   python create_user.py --role staff
   ```
5. Start the app with `python app.py` and open http://127.0.0.1:5001. To check the database
   connection, go to `/api/db-status`.

## Tests

```
pytest -v
```
The tests use mongomock, an in-memory fake of MongoDB, so they never connect to Atlas.

## Project layout

```
app.py           all the routes, for every role
database.py      SQLite (users) and MongoDB (cases, audit log) access
security.py      password hashing, input validation, field encryption
create_user.py   creates staff/admin accounts
templates/ static/   front end
tests/           unit and integration tests
docs/            requirements, threat model (STRIDE), evaluation, deployment
```

## Security controls

| Threat | What the app does about it |
|---|---|
| Stolen passwords | Argon2id hashing, minimum 12 characters |
| Brute force | 5 failed logins locks the account for 15 minutes. Login errors are generic and the unknown-user check is timing-safe |
| Session theft or fixation | HttpOnly and SameSite cookies, a fresh session on login, 30 minute lifetime, user re-checked on every request |
| Forged requests | CSRF token on every POST form |
| Injection | Parameterised SQL, fixed-key Mongo queries, whitelist validation |
| XSS | Jinja auto-escaping plus a Content-Security-Policy |
| Data theft | Case text and staff notes are encrypted at rest with Fernet |
| Seeing other people's data | Role check on every route, and the owner id is part of every student query |
| Unauthorised changes | Students can only edit or withdraw while a case is *New*. "Delete" is really archive. Filters include owner and state |
| Denying actions | Audit log of logins, case access and changes. It never stores passwords or case text |
| Misconfiguration | The app won't start without valid secrets. Security headers are set and error pages are generic |

Longer write-ups are in [requirements](docs/requirements.md), [threat model](docs/threat-model.md),
[evaluation](docs/evaluation.md) and [deployment](docs/deployment.md).


## AI use statement

I used Claude (Anthropic's AI assistant) while working on this project.

- **README wording:** Claude helped me reword this README so it reads more clearly. 
- **[Code / debugging / design / tests / docs]:** Claude helped me code, debugging this project so it reads more clearly. The technical content describes my own implementation. Docs are being reword using the help of the AI.

I ran and tested the application myself.I do all the vesrion control, branching and code push to git repo by myself. I read and understand all of the code submitted, and I changed or rejected AI suggestions where they were wrong or didn't fit my design. Any security decisions, such as the choice of controls and the threat model.
