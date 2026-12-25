#!/usr/bin/env python3
"""Dukani ERP self-hosted local server.

Serves the static web app/APK files and provides a small local API compatible
with the app's existing cloud client (owner auth, employees, snapshot sync and
file/image uploads). All data is stored locally on disk.
"""
import base64
import hashlib
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

ROOT = os.environ.get("DUKANI_ROOT") or ("/home/user/Dukani-ERP" if os.path.isdir("/home/user/Dukani-ERP") else os.getcwd())
WEB_ROOT = os.path.join(ROOT, "web")
DATA_DIR = os.path.join(ROOT, "server")
UPLOAD_DIR = os.path.join(ROOT, "uploads")
DB_PATH = os.path.join(DATA_DIR, "dukani.db")
PORT = int(os.environ.get("DUKANI_PORT") or os.environ.get("SERVER_PORT") or os.environ.get("PORT") or "8088")
MAX_UPLOAD = 15 * 1024 * 1024
OWNER_ID = "owner"
LOCK = threading.RLock()


def _postgres_dsn():
    dsn = (os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL") or "").strip()
    if dsn.startswith("postgres://"):
        dsn = "postgresql://" + dsn[len("postgres://"):]
    return dsn


# Dukani stores all data on this server in files only:
#   server/dukani.db (SQLite) + uploads/ (product images and attachments).
# External cloud databases are ignored; PostgreSQL is disabled.
DATABASE_URL = ""
USE_POSTGRES = False
PG_DRIVER = ""
PG_IMPORT_ERROR = ""
psycopg2 = None
psycopg = None
RealDictCursor = None
dict_row = None
if USE_POSTGRES:
    try:
        import psycopg2
        from psycopg2.extras import RealDictCursor
        PG_DRIVER = "psycopg2"
    except Exception as exc:
        PG_IMPORT_ERROR = str(exc)
        try:
            import psycopg
            from psycopg.rows import dict_row
            PG_DRIVER = "psycopg"
            PG_IMPORT_ERROR = ""
        except Exception as exc2:
            PG_IMPORT_ERROR = f"{exc}; {exc2}"


SCHEMA = """
CREATE TABLE IF NOT EXISTS owner_account (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS profiles (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL DEFAULT 'owner',
    local_id TEXT NOT NULL,
    username TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    role_id TEXT NOT NULL DEFAULT 'employee',
    role_name TEXT NOT NULL DEFAULT 'موظف',
    permissions TEXT NOT NULL DEFAULT '{}',
    branch_ids TEXT NOT NULL DEFAULT '[]',
    active INTEGER NOT NULL DEFAULT 1,
    is_owner INTEGER NOT NULL DEFAULT 0,
    password_hash TEXT NOT NULL DEFAULT '',
    last_login_at TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS profiles_owner_local
    ON profiles(owner_id, local_id);
CREATE TABLE IF NOT EXISTS snapshots (
    owner_id TEXT PRIMARY KEY,
    records TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    refresh_token TEXT UNIQUE NOT NULL,
    user_type TEXT NOT NULL,
    user_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_meta (
    owner_id TEXT PRIMARY KEY,
    revision INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS changes (
    id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    employee_id TEXT NOT NULL,
    record_id TEXT NOT NULL,
    op TEXT NOT NULL,
    payload TEXT,
    created_at TEXT NOT NULL
);
"""


class PgConnection:
    def __init__(self, dsn):
        if PG_DRIVER == "psycopg2":
            self._conn = psycopg2.connect(dsn, connect_timeout=15)
        elif PG_DRIVER == "psycopg":
            self._conn = psycopg.connect(dsn, connect_timeout=15)
        else:
            raise RuntimeError(
                "PostgreSQL driver is not installed. Add psycopg2-binary (or psycopg) to the server packages. "
                + PG_IMPORT_ERROR
            )
        self._conn.autocommit = True

    def execute(self, sql, params=()):
        sql = sql.replace("?", "%s")
        if PG_DRIVER == "psycopg2":
            cur = self._conn.cursor(cursor_factory=RealDictCursor)
        else:
            cur = self._conn.cursor(row_factory=dict_row)
        cur.execute(sql, tuple(params) if params is not None else ())
        return cur

    def commit(self):
        try:
            self._conn.commit()
        except Exception:
            pass

    def close(self):
        try:
            self._conn.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type:
            try:
                self._conn.rollback()
            except Exception:
                pass
        else:
            try:
                self._conn.commit()
            except Exception:
                pass
        self.close()
        return False


def db():
    if USE_POSTGRES:
        return PgConnection(DATABASE_URL)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    conn = db()
    try:
        if USE_POSTGRES:
            for statement in SCHEMA.split(";"):
                statement = statement.strip()
                if statement:
                    conn.execute(statement)
        else:
            conn.executescript(SCHEMA)
    finally:
        conn.close()


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    iterations = 210000
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), iterations
    ).hex()
    return f"pbkdf2_sha256${iterations}${salt}${digest}"


def verify_password(password, stored):
    try:
        algo, iterations, salt, expected = stored.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations)
        ).hex()
        return secrets.compare_digest(digest, expected)
    except Exception:
        return False


def text(value):
    return str("" if value is None else value).strip()


def normalize_id(value):
    value = text(value).lower()
    value = re.sub(
        "[\u0660-\u0669]", lambda m: str(ord(m.group(0)) - 0x0660), value
    )
    value = re.sub(
        "[\u06f0-\u06f9]", lambda m: str(ord(m.group(0)) - 0x06f0), value
    )
    return value


def phone_keys(value):
    raw = re.sub(r"[\s()\-+/. ]", "", normalize_id(value))
    keys = set()
    if not raw:
        return keys
    keys.add(raw)
    if raw.startswith("00964"):
        keys.add("0" + raw[5:])
    if raw.startswith("964"):
        keys.add("0" + raw[3:])
    if raw.startswith("0"):
        keys.add(raw[1:])
    return keys


RULES = {
    "prod": ("inventory", "product"),
    "cust": ("customers", "customer"),
    "supplier": ("purchases", "supplier"),
    "sale": ("sales", "invoice"),
    "buy": ("purchases", "invoice"),
    "quote": ("sales", "quote"),
    "pquote": ("purchases", "quote"),
    "ret": ("sales", "return"),
    "pret": ("purchases", "return"),
    "in": ("finance", "receipt"),
    "out": ("finance", "expense"),
    "jv": ("accounts", "journal"),
    "permit": ("inventory", "permit"),
    "branch": ("branches", "branch"),
    "price": ("inventory", "priceList"),
    "financeTransfer": ("finance", "bank"),
    "installmentAgreement": ("sales", "invoice"),
}


def perm_list(profile, module):
    perms = profile.get("permissions") or {}
    values = perms.get(module) if isinstance(perms, dict) else None
    return [text(x) for x in values] if isinstance(values, list) else []


def has_perm(profile, module, entity, action, scope=""):
    if profile.get("is_owner"):
        return True
    values = perm_list(profile, module)
    a, e, s = text(action), text(entity), text(scope)
    if a in values or f"{e}.{a}" in values:
        return True
    if s and f"{e}.{a}{s}" in values:
        return True
    if s and f"{e}.{s}.{a}" in values:
        return True
    return False


def can_view(profile, module, entity):
    return any(
        has_perm(profile, module, entity, action)
        for action in (
            "view", "viewAll", "viewOwn",
            "manage", "create", "editAll", "editOwn",
            "delete", "deleteAll", "deleteOwn",
            "openAll", "openOwn", "closeAll", "closeOwn",
            "transfer", "approve", "date", "statuses", "shipping",
        )
    )


def branch_ids(profile):
    ids = profile.get("branch_ids") or []
    return [text(x) for x in ids if text(x)] if isinstance(ids, list) else []


def record_branches(record):
    values = []
    for key in ("branchId", "branch_id", "branch", "warehouseId", "warehouse_id", "warehouse"):
        val = record.get(key) if isinstance(record, dict) else None
        if isinstance(val, list):
            values.extend(val)
        elif isinstance(val, dict):
            values.append(val.get("id") or val.get("code") or val.get("name"))
        elif val not in (None, ""):
            values.append(val)
    for key in ("branchIds", "branch_ids"):
        val = record.get(key) if isinstance(record, dict) else None
        if isinstance(val, list):
            values.extend(val)
    return list(dict.fromkeys(text(x) for x in values if text(x)))


def in_allowed_branch(record, profile):
    if profile.get("is_owner"):
        return True
    allowed = branch_ids(profile)
    if not allowed:
        return True
    branches = record_branches(record)
    if not branches:
        return True
    return any(b in allowed for b in branches)


HIDDEN = {
    "password",
    "passwordCredential",
    "credential",
    "secret",
    "service_role",
    "refresh_token",
    "access_token",
    "file",
    "blob",
}


def clean(value):
    if isinstance(value, list):
        return [clean(item) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if key in HIDDEN:
                continue
            out[key] = clean(item)
        return out
    return value


def sanitize_settings(record):
    out = clean(record)
    out.pop("users", None)
    return out


def show_records(records, profile):
    if profile.get("is_owner"):
        return [clean(r) for r in records]
    out = []
    for record in records:
        if not isinstance(record, dict):
            continue
        if record.get("id") == "settings" and record.get("type") in ("set", "settings"):
            out.append(sanitize_settings(record))
            continue
        rule = RULES.get(record.get("type"))
        if not rule:
            continue
        if not can_view(profile, rule[0], rule[1]):
            continue
        if not in_allowed_branch(record, profile):
            continue
        out.append(clean(record))
    return out


def row_profile(row):
    if row is None:
        return None
    data = dict(row)
    try:
        data["permissions"] = json.loads(data.get("permissions") or "{}")
    except Exception:
        data["permissions"] = {}
    try:
        data["branch_ids"] = json.loads(data.get("branch_ids") or "[]")
    except Exception:
        data["branch_ids"] = []
    data["is_owner"] = bool(data.get("is_owner"))
    data["active"] = bool(data.get("active"))
    return data


def public_profile(profile):
    if not profile:
        return None
    out = {
        "id": profile.get("id"),
        "username": profile.get("username", ""),
        "email": profile.get("email", ""),
        "phone": profile.get("phone", ""),
        "name": profile.get("name", ""),
        "role_id": profile.get("role_id", "employee"),
        "role_name": profile.get("role_name", "موظف"),
        "permissions": profile.get("permissions", {}),
        "branch_ids": profile.get("branch_ids", []),
        "active": profile.get("active", False),
        "is_owner": profile.get("is_owner", False),
    }
    return out


def issue_session(conn, user_type, user_id):
    token = secrets.token_urlsafe(32)
    refresh = secrets.token_urlsafe(48)
    now = int(time.time())
    expires = now + 60 * 60 * 24 * 365
    conn.execute(
        "INSERT INTO sessions(token, refresh_token, user_type, user_id, created_at, expires_at) VALUES (?,?,?,?,?,?)",
        (token, refresh, user_type, user_id, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), expires),
    )
    return token, refresh, expires - now


def get_snapshot(conn):
    row = conn.execute("SELECT records FROM snapshots WHERE owner_id=?", (OWNER_ID,)).fetchone()
    if not row:
        return []
    try:
        data = json.loads(row["records"] or "[]")
        return data if isinstance(data, list) else []
    except Exception:
        return []


def save_snapshot(conn, records):
    conn.execute(
        "INSERT INTO snapshots(owner_id, records, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(owner_id) DO UPDATE SET records=excluded.records, updated_at=excluded.updated_at",
        (OWNER_ID, json.dumps(records, ensure_ascii=False), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
    )


def current_revision(conn):
    row = conn.execute("SELECT revision FROM sync_meta WHERE owner_id=?", (OWNER_ID,)).fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO sync_meta(owner_id, revision, updated_at) VALUES (?,?,?) "
            "ON CONFLICT(owner_id) DO NOTHING",
            (OWNER_ID, 0, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        )
        return 0
    try:
        return int(row["revision"] or 0)
    except Exception:
        return 0


def bump_revision(conn):
    revision = current_revision(conn) + 1
    conn.execute(
        "INSERT INTO sync_meta(owner_id, revision, updated_at) VALUES (?,?,?) "
        "ON CONFLICT(owner_id) DO UPDATE SET revision=excluded.revision, updated_at=excluded.updated_at",
        (OWNER_ID, revision, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
    )
    return revision


def changes_after(conn, after_seq, limit=1000):
    rows = conn.execute(
        "SELECT id, seq, employee_id, record_id, op, payload, created_at "
        "FROM changes WHERE seq > ? ORDER BY seq ASC, created_at ASC LIMIT ?",
        (int(after_seq or 0), int(limit)),
    ).fetchall()
    out = []
    for row in rows:
        payload = None
        try:
            payload = json.loads(row["payload"]) if row["payload"] else None
        except Exception:
            payload = None
        out.append({
            "clientChangeId": row["id"],
            "seq": int(row["seq"] or 0),
            "employeeId": row["employee_id"],
            "recordId": row["record_id"],
            "op": row["op"],
            "record": payload,
            "createdAt": row["created_at"],
        })
    return out


def append_change(conn, change_id, seq, employee_id, record_id, op, payload):
    conn.execute(
        "INSERT INTO changes(id, seq, employee_id, record_id, op, payload, created_at) VALUES (?,?,?,?,?,?,?)",
        (
            change_id,
            int(seq),
            employee_id,
            record_id,
            op,
            json.dumps(payload, ensure_ascii=False) if payload is not None else None,
            time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        ),
    )


def change_exists(conn, change_id):
    row = conn.execute("SELECT id FROM changes WHERE id=?", (change_id,)).fetchone()
    return bool(row)


def can_write_record(profile, record, existing, op):
    if profile.get("is_owner"):
        return True
    if not isinstance(record, dict):
        return False
    rule = RULES.get(text(record.get("type")))
    if not rule:
        return False
    module, entity = rule
    if op == "delete":
        actions = ("delete", "deleteAll", "deleteOwn", "manage")
    elif existing is None:
        actions = ("create", "createAll", "createOwn", "manage", "transfer")
    else:
        actions = ("edit", "editAll", "editOwn", "manage", "create", "createAll", "createOwn", "transfer")
    if any(has_perm(profile, module, entity, action) for action in actions):
        return True
    # Sale invoices may automatically create/update receipt rows for paid amount.
    if entity == "receipt" and text(record.get("type")) == "in":
        if op == "delete":
            return any(has_perm(profile, "sales", "invoice", action) for action in ("deleteAll", "deleteOwn", "editAll", "editOwn", "manage"))
        return any(has_perm(profile, "sales", "invoice", action) for action in ("createAll", "createOwn", "create", "editAll", "editOwn", "manage"))
    # Permits have date/approval actions in addition to create/manage.
    if entity == "permit" and op != "delete":
        return any(has_perm(profile, module, entity, action) for action in ("date", "approve"))
    return False


def current_session(conn, token):
    if not token:
        return None
    row = conn.execute("SELECT * FROM sessions WHERE token=?", (token,)).fetchone()
    if not row or int(row["expires_at"]) < int(time.time()):
        return None
    return dict(row)


def owner_profile(conn):
    row = conn.execute("SELECT * FROM owner_account WHERE id=?", (OWNER_ID,)).fetchone()
    return {
        "id": OWNER_ID,
        "email": row["email"] if row else "",
        "is_owner": True,
        "active": True,
        "permissions": {},
        "branch_ids": [],
    }


def json_error(message, status=400):
    return {"__status": status, "error": message}


def handle_auth_password(conn, body):
    email = text(body.get("email")).lower()
    password = str(body.get("password") or "")
    if not email or not password:
        return json_error("Invalid login credentials", 400)
    row = conn.execute("SELECT * FROM owner_account WHERE id=?", (OWNER_ID,)).fetchone()
    if row is None:
        if len(password) < 6:
            return json_error("كلمة مرور المالك يجب ألا تقل عن 6 أحرف.", 400)
        conn.execute(
            "INSERT INTO owner_account(id, email, password_hash, created_at) VALUES (?,?,?,?)",
            (OWNER_ID, email, hash_password(password), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM owner_account WHERE id=?", (OWNER_ID,)).fetchone()
    if email != text(row["email"]).lower() or not verify_password(password, row["password_hash"]):
        return json_error("Invalid login credentials", 400)
    token, refresh, expires = issue_session(conn, "owner", OWNER_ID)
    conn.commit()
    return {
        "access_token": token,
        "refresh_token": refresh,
        "expires_in": expires,
        "token_type": "bearer",
        "user": {"id": OWNER_ID, "email": row["email"]},
    }


def handle_auth_refresh(conn, body):
    refresh = text(body.get("refresh_token"))
    row = conn.execute("SELECT * FROM sessions WHERE refresh_token=?", (refresh,)).fetchone()
    if not row:
        return json_error("Invalid Refresh Token", 400)
    if row["user_type"] == "employee":
        prof = conn.execute("SELECT * FROM profiles WHERE id=?", (row["user_id"],)).fetchone()
        if not prof or not bool(prof["active"]):
            return json_error("انتهت جلسة الدخول.", 401)
    token = secrets.token_urlsafe(32)
    expires = int(time.time()) + 60 * 60 * 24 * 365
    conn.execute(
        "INSERT INTO sessions(token, refresh_token, user_type, user_id, created_at, expires_at) VALUES (?,?,?,?,?,?)",
        (token, secrets.token_urlsafe(48), row["user_type"], row["user_id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), expires),
    )
    # Keep old refresh token valid too for resilience.
    conn.execute("UPDATE sessions SET expires_at=? WHERE token=?", (expires, token))
    conn.commit()
    new_refresh = conn.execute("SELECT refresh_token FROM sessions WHERE token=?", (token,)).fetchone()["refresh_token"]
    email = ""
    if row["user_type"] == "owner":
        r = conn.execute("SELECT email FROM owner_account WHERE id=?", (OWNER_ID,)).fetchone()
        email = r["email"] if r else ""
    else:
        r = conn.execute("SELECT email FROM profiles WHERE id=?", (row["user_id"],)).fetchone()
        email = r["email"] if r else ""
    return {
        "access_token": token,
        "refresh_token": new_refresh,
        "expires_in": expires - int(time.time()),
        "token_type": "bearer",
        "user": {"id": row["user_id"], "email": email},
    }


def handle_login(conn, body):
    raw_identity = text(body.get("identity"))
    identity = normalize_id(raw_identity)
    password = str(body.get("password") or "")
    if not identity or not password:
        return json_error("أدخل اسم المستخدم وكلمة المرور.", 400)
    rows = [row_profile(r) for r in conn.execute("SELECT * FROM profiles WHERE active=1 ORDER BY created_at ASC").fetchall()]
    matches = []
    for p in rows:
        if any(normalize_id(v) == identity for v in (p.get("username"), p.get("email"), p.get("local_id"), p.get("phone")) if v):
            matches.append(p)
    if not matches:
        name_key = re.sub(r"\s+", " ", identity).strip()
        matches = [p for p in rows if re.sub(r"\s+", " ", normalize_id(p.get("name"))).strip() == name_key]
    if not matches:
        keys = phone_keys(raw_identity)
        if keys:
            for p in rows:
                if keys & phone_keys(p.get("phone")):
                    matches.append(p)
    if not matches:
        return json_error("اسم المستخدم غير موجود أو موقوف.", 400)
    if len(matches) > 1:
        return json_error("هذا الاسم أو الهاتف مشترك بين أكثر من حساب. استخدم البريد الإلكتروني أو رمز المستخدم.", 400)
    profile = matches[0]
    if profile.get("is_owner"):
        return json_error("هذا الحساب ليس حساب موظف.", 400)
    if not verify_password(password, profile.get("password_hash", "")):
        return json_error("اسم المستخدم أو كلمة المرور غير صحيحة.", 400)
    token, refresh, expires = issue_session(conn, "employee", profile["id"])
    conn.execute("UPDATE profiles SET last_login_at=? WHERE id=?", (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), profile["id"]))
    conn.commit()
    records = get_snapshot(conn)
    return {
        "access_token": token,
        "refresh_token": refresh,
        "expires_in": expires,
        "token_type": "bearer",
        "user": {"id": profile["id"], "email": profile.get("email", "")},
        "profile": public_profile(profile),
        "records": show_records(records, profile),
        "revision": current_revision(conn),
    }


def handle_gateway(conn, body, token):
    action = text(body.get("action"))
    if action == "login":
        return handle_login(conn, body)
    session = current_session(conn, token)
    if not session:
        return json_error("انتهت جلسة الدخول.", 401)
    if session["user_type"] == "owner":
        profile = owner_profile(conn)
    else:
        row = conn.execute("SELECT * FROM profiles WHERE id=?", (session["user_id"],)).fetchone()
        profile = row_profile(row)
        if not profile or not profile.get("active"):
            return json_error("الحساب موقوف أو غير مسجل.", 401)
    if action == "whoami":
        return {"owner": bool(profile.get("is_owner")), "profile": public_profile(profile)}
    if action == "snapshot":
        records = get_snapshot(conn)
        return {"records": show_records(records, profile), "profile": public_profile(profile), "revision": current_revision(conn)}
    if action == "publish":
        if not profile.get("is_owner"):
            return json_error("المالك فقط يستطيع نشر البيانات.", 403)
        records = body.get("records")
        if not isinstance(records, list):
            return json_error("بيانات غير صالحة.", 400)
        current_rev = current_revision(conn)
        base_revision = body.get("baseRevision")
        if base_revision is not None:
            try:
                base_revision = int(base_revision)
            except Exception:
                base_revision = current_rev
            if base_revision != current_rev:
                return {
                    "__status": 409,
                    "error": "وصلت تعديلات جديدة من الموظفين. سيتم دمجها ثم إعادة النشر.",
                    "conflict": True,
                    "revision": current_rev,
                    "changes": changes_after(conn, base_revision),
                }
        save_snapshot(conn, clean(records))
        revision = bump_revision(conn)
        conn.commit()
        return {"ok": True, "revision": revision}
    if action == "changes":
        if not profile.get("is_owner"):
            return json_error("المالك فقط يستطيع سحب تغييرات الموظفين.", 403)
        try:
            after = int(body.get("after") or 0)
        except Exception:
            after = 0
        return {"revision": current_revision(conn), "changes": changes_after(conn, after)}
    if action == "change":
        if profile.get("is_owner"):
            return json_error("هذه العملية متاحة لحسابات الموظفين فقط.", 403)
        items = body.get("changes")
        if not isinstance(items, list) or not items:
            return json_error("لا توجد تغييرات للإرسال.", 400)
        if len(items) > 500:
            return json_error("عدد التغييرات كبير جدًا.", 400)
        snapshot_records = get_snapshot(conn)
        records_map = {}
        for rec in snapshot_records:
            if isinstance(rec, dict) and text(rec.get("id")):
                records_map[text(rec.get("id"))] = rec
        mutated = False
        applied = []
        rejected = []
        for item in items:
            if not isinstance(item, dict):
                continue
            change_id = text(item.get("clientChangeId")) or str(uuid.uuid4())
            record_id = text(item.get("recordId"))
            op = text(item.get("op")).lower()
            if not record_id or op not in ("upsert", "delete"):
                rejected.append({"clientChangeId": change_id, "error": "تغيير غير صالح."})
                continue
            if change_exists(conn, change_id):
                applied.append(change_id)
                continue
            if record_id == "settings" or record_id.startswith("settings"):
                rejected.append({"clientChangeId": change_id, "error": "إعدادات النظام لا تُرسل من حساب الموظف."})
                continue
            existing = records_map.get(record_id)
            raw_record = item.get("record")
            record = raw_record if isinstance(raw_record, dict) else None
            if op == "delete":
                record_for_check = record if record is not None else existing
                if existing is None:
                    applied.append(change_id)
                    continue
                if not record_for_check:
                    rejected.append({"clientChangeId": change_id, "error": "تعذّر التحقق من السجل المحذوف."})
                    continue
                if text(record_for_check.get("id")) != record_id:
                    record_for_check = {**record_for_check, "id": record_id}
                if not can_write_record(profile, record_for_check, existing, "delete") or not in_allowed_branch(existing, profile):
                    rejected.append({"clientChangeId": change_id, "error": "لا تملك صلاحية حذف هذا السجل."})
                    continue
                del records_map[record_id]
                seq = bump_revision(conn)
                append_change(conn, change_id, seq, profile.get("id", ""), record_id, "delete", None)
                applied.append(change_id)
                mutated = True
                continue
            if record is None:
                rejected.append({"clientChangeId": change_id, "error": "بيانات السجل مفقودة."})
                continue
            if text(record.get("id")) != record_id:
                record = {**record, "id": record_id}
            if record.get("type") in ("set", "settings"):
                rejected.append({"clientChangeId": change_id, "error": "إعدادات النظام لا تُرسل من حساب الموظف."})
                continue
            if not can_write_record(profile, record, existing, "upsert") or not in_allowed_branch(record, profile):
                rejected.append({"clientChangeId": change_id, "error": "لا تملك صلاحية تعديل هذا السجل."})
                continue
            clean_record = clean(record)
            records_map[record_id] = clean_record
            seq = bump_revision(conn)
            append_change(conn, change_id, seq, profile.get("id", ""), record_id, "upsert", clean_record)
            applied.append(change_id)
            mutated = True
        if mutated:
            save_snapshot(conn, list(records_map.values()))
        conn.commit()
        return {
            "ok": True,
            "revision": current_revision(conn),
            "applied": applied,
            "rejected": rejected,
        }
    if action == "employee":
        if not profile.get("is_owner"):
            return json_error("المالك فقط يستطيع إدارة الموظفين.", 403)
        emp = body.get("employee") or {}
        email = text(emp.get("email")).lower()
        password = str(emp.get("password") or "")
        local_id = text(emp.get("localId") or emp.get("id"))
        username = text(emp.get("username"))
        if not email or not local_id or not username:
            return json_error("بيانات الموظف غير مكتملة.", 400)
        existing = conn.execute(
            "SELECT * FROM profiles WHERE owner_id=? AND local_id=?", (OWNER_ID, local_id)
        ).fetchone()
        active = emp.get("active") is not False
        if existing is None and not active:
            return {"ok": True, "skipped": True}
        if existing is None and len(password) < 6:
            return json_error("كلمة مرور الموظف يجب ألا تقل عن 6 أحرف.", 400)
        pid = existing["id"] if existing else str(uuid.uuid4())
        perms = emp.get("permissions") if isinstance(emp.get("permissions"), dict) else {}
        branches = emp.get("branchIds") if isinstance(emp.get("branchIds"), list) else []
        pw_hash = hash_password(password) if password else (existing["password_hash"] if existing else "")
        if existing:
            conn.execute(
                """UPDATE profiles SET username=?, email=?, phone=?, name=?, role_id=?, role_name=?,
                   permissions=?, branch_ids=?, active=?, is_owner=0, password_hash=? WHERE id=?""",
                (
                    username,
                    email,
                    text(emp.get("phone")),
                    text(emp.get("name")),
                    text(emp.get("roleId") or "employee"),
                    text(emp.get("roleName") or "موظف"),
                    json.dumps(perms, ensure_ascii=False),
                    json.dumps([text(x) for x in branches if text(x)], ensure_ascii=False),
                    1 if active else 0,
                    pw_hash,
                    pid,
                ),
            )
        else:
            conn.execute(
                """INSERT INTO profiles(id, owner_id, local_id, username, email, phone, name, role_id, role_name,
                   permissions, branch_ids, active, is_owner, password_hash, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0,?,?)""",
                (
                    pid,
                    OWNER_ID,
                    local_id,
                    username,
                    email,
                    text(emp.get("phone")),
                    text(emp.get("name")),
                    text(emp.get("roleId") or "employee"),
                    text(emp.get("roleName") or "موظف"),
                    json.dumps(perms, ensure_ascii=False),
                    json.dumps([text(x) for x in branches if text(x)], ensure_ascii=False),
                    1 if active else 0,
                    pw_hash,
                    time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                ),
            )
        conn.commit()
        return {"ok": True, "id": pid}
    return json_error("عملية غير معروفة.", 400)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        print("[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), fmt % args), flush=True)

    def _send(self, status, body, content_type="application/json; charset=utf-8", headers=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "authorization,apikey,content-type,x-file-name")
        self.send_header("Access-Control-Allow-Methods", "GET,POST,OPTIONS,HEAD")
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _bearer(self):
        auth = self.headers.get("Authorization", "")
        return auth[7:].strip() if auth.lower().startswith("bearer ") else ""

    def _static(self, path):
        if path.startswith("/uploads/"):
            base = UPLOAD_DIR
            rel = unquote(path[len("/uploads/"):])
        else:
            base = WEB_ROOT
            rel = unquote(path.lstrip("/"))
            if not rel or rel.endswith("/"):
                rel = (rel + "index.html").lstrip("/")
        full = os.path.abspath(os.path.join(base, rel))
        base_abs = os.path.abspath(base)
        if not (full == base_abs or full.startswith(base_abs + os.sep)):
            return self._send(403, {"error": "forbidden"})
        if not os.path.isfile(full):
            # Fallback to ROOT for downloads/APK if not present in web/
            if base == WEB_ROOT:
                alt = os.path.abspath(os.path.join(ROOT, rel))
                if alt.startswith(os.path.abspath(ROOT) + os.sep) and os.path.isfile(alt):
                    full = alt
                else:
                    return self._send(404, {"error": "not found"})
            else:
                return self._send(404, {"error": "not found"})
        ctype = mimetypes.guess_type(full)[0] or "application/octet-stream"
        if full.endswith(".html"):
            ctype = "text/html; charset=utf-8"
        elif full.endswith(".apk"):
            ctype = "application/vnd.android.package-archive"
        elif full.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif full.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        with open(full, "rb") as f:
            data = f.read()
        self._send(200, data, ctype, {"Cache-Control": "no-cache"})

    def do_OPTIONS(self):
        self._send(204, b"", "text/plain")

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/health":
            with LOCK, db() as conn:
                owner = conn.execute("SELECT email FROM owner_account WHERE id=?", (OWNER_ID,)).fetchone()
                emp_count = conn.execute("SELECT COUNT(*) c FROM profiles").fetchone()["c"]
                records = get_snapshot(conn)
                return self._send(200, {
                    "ok": True,
                    "mode": "local",
                    "database": "postgresql" if USE_POSTGRES else "sqlite",
                    "owner_configured": bool(owner),
                    "employees": emp_count,
                    "records": len(records),
                    "uploads": sum(len(files) for _, _, files in os.walk(UPLOAD_DIR)),
                })
            return
        return self._static(path)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path == "/api/upload":
            token = self._bearer()
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0:
                return self._send(400, {"error": "الملف فارغ."})
            if length > MAX_UPLOAD:
                return self._send(413, {"error": "حجم الملف كبير جدًا."})
            with LOCK, db() as conn:
                session = current_session(conn, token)
                if session and session.get("user_type") == "employee":
                    emp = conn.execute("SELECT active FROM profiles WHERE id=?", (session.get("user_id"),)).fetchone()
                    if not emp or not bool(emp["active"]):
                        session = None
            if not session:
                return self._send(401, {"error": "انتهت جلسة الدخول."})
            collection = re.sub(r"[^a-zA-Z0-9_-]", "", (query.get("collection") or ["productFiles"])[0]) or "productFiles"
            name = unquote((query.get("name") or ["file"])[0])
            name = os.path.basename(name).replace("\x00", "")
            safe = re.sub(r"[^A-Za-z0-9._\- \u0600-\u06FF]", "_", name).strip() or "file"
            folder = os.path.join(UPLOAD_DIR, collection)
            os.makedirs(folder, exist_ok=True)
            stored = f"{uuid.uuid4().hex}-{safe}"
            data = self.rfile.read(length)
            with open(os.path.join(folder, stored), "wb") as f:
                f.write(data)
            return self._send(200, {
                "ok": True,
                "url": f"/uploads/{collection}/{stored}",
                "name": name,
                "size": len(data),
            })
        body = self._json_body()
        try:
            with LOCK, db() as conn:
                if path == "/auth/v1/token":
                    grant = (query.get("grant_type") or [""])[0]
                    if grant == "password":
                        result = handle_auth_password(conn, body)
                    elif grant == "refresh_token":
                        result = handle_auth_refresh(conn, body)
                    else:
                        result = json_error("نوع المصادقة غير مدعوم.", 400)
                elif path == "/functions/v1/smart-processor":
                    result = handle_gateway(conn, body, self._bearer())
                else:
                    result = json_error("المسار غير موجود.", 404)
            if isinstance(result, dict) and result.get("__status"):
                return self._send(result["__status"], result)
            return self._send(200, result)
        except Exception as exc:
            return self._send(500, {"error": f"خطأ في الخادم: {exc}"})


def main():
    init_db()
    ThreadingHTTPServer.allow_reuse_address = True
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"Dukani local server listening on 0.0.0.0:{PORT} root={ROOT} database={'postgresql' if USE_POSTGRES else 'sqlite'}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
