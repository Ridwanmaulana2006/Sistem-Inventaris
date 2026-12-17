"""Sistem Inventaris: Flask + SQLite dengan autentikasi dan RBAC (admin / user)."""

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

logger = logging.getLogger("inventaris")

KODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,32}$")
ANGKA_RE = re.compile(r"^\d{1,7}$")

MAX_FAILS = 5
LOCK_SECONDS = 300
_failed_logins = {}

# Hash pembanding agar waktu respons sama untuk username yang tidak ada
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'user'))
);
CREATE TABLE IF NOT EXISTS barang (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kode         TEXT NOT NULL UNIQUE,
    nama         TEXT NOT NULL,
    kategori     TEXT NOT NULL,
    stok         INTEGER NOT NULL CHECK (stok >= 0),
    stok_minimum INTEGER NOT NULL DEFAULT 0 CHECK (stok_minimum >= 0),
    lokasi       TEXT NOT NULL,
    diperbarui   TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    waktu      TEXT NOT NULL,
    event      TEXT NOT NULL,
    tingkat    TEXT NOT NULL,
    username   TEXT NOT NULL,
    role       TEXT NOT NULL,
    ip         TEXT NOT NULL,
    metode     TEXT NOT NULL,
    path       TEXT NOT NULL,
    detail     TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    hash       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log (event);
CREATE TRIGGER IF NOT EXISTS audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log bersifat append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log bersifat append-only'); END;
"""

GENESIS_HASH = "0" * 64
AUDIT_PAGE_SIZE = 50
AUDIT_KEY = b""  # diisi dari SECRET_KEY saat create_app()

SAMPLE_BARANG = [
    ("ATK-0001", "Kertas A4 80 gsm", "Alat Tulis", 120, 40, "Gudang A / Rak 1"),
    ("ATK-0002", "Pulpen hitam 0.5 mm", "Alat Tulis", 36, 50, "Gudang A / Rak 1"),
    ("ATK-0003", "Map plastik folio", "Alat Tulis", 210, 60, "Gudang A / Rak 2"),
    ("ELK-0010", "Mouse nirkabel", "Elektronik", 18, 10, "Gudang B / Rak 3"),
    ("ELK-0011", "Keyboard USB", "Elektronik", 7, 10, "Gudang B / Rak 3"),
    ("ELK-0012", "Kabel HDMI 2 m", "Elektronik", 25, 15, "Gudang B / Rak 4"),
    ("PRB-0100", "Kursi kerja ergonomis", "Perabot", 12, 5, "Gudang C / Zona 1"),
    ("PRB-0101", "Meja lipat 120 cm", "Perabot", 4, 5, "Gudang C / Zona 1"),
    ("KBR-0200", "Tisu dapur", "Kebersihan", 64, 30, "Gudang A / Rak 5"),
    ("KBR-0201", "Cairan pembersih lantai 5 L", "Kebersihan", 9, 10, "Gudang A / Rak 5"),
]


class ConfigError(RuntimeError):
    """Konfigurasi environment tidak lengkap atau tidak aman."""


def configure_logging():
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    )
    level_name = os.environ.get("LOG_LEVEL", "INFO").upper()
    logger.handlers[:] = [handler]
    logger.setLevel(getattr(logging, level_name, logging.INFO))
    logger.propagate = False


def read_config():
    """Baca seluruh rahasia dari environment variables dan validasi."""
    secret_key = os.environ.get("SECRET_KEY", "")
    if len(secret_key) < 32:
        raise ConfigError("SECRET_KEY wajib diisi dan minimal 32 karakter.")

    accounts = []
    for prefix, role in (("ADMIN", "admin"), ("USER", "user")):
        username = os.environ.get(f"{prefix}_USERNAME", "").strip()
        password = os.environ.get(f"{prefix}_PASSWORD", "")
        if not USERNAME_RE.match(username):
            raise ConfigError(
                f"{prefix}_USERNAME wajib diisi: 3-32 karakter "
                "(huruf, angka, titik, garis bawah, tanda hubung)."
            )
        if len(password) < 10:
            raise ConfigError(f"{prefix}_PASSWORD wajib diisi dan minimal 10 karakter.")
        accounts.append((username, password, role))

    if accounts[0][0].lower() == accounts[1][0].lower():
        raise ConfigError("ADMIN_USERNAME dan USER_USERNAME tidak boleh sama.")

    return {
        "secret_key": secret_key,
        "accounts": accounts,
        "database": os.environ.get("DATABASE_PATH", "inventaris.db"),
        "cookie_secure": os.environ.get("COOKIE_SECURE", "false").lower() == "true",
        "seed_sample": os.environ.get("SEED_SAMPLE_DATA", "true").lower() == "true",
    }


def clean_for_log(value, limit=64):
    """Hapus karakter kontrol dan karakter tak terduga agar log tidak dapat dipalsukan."""
    return re.sub(r"[^\w.@/-]", "?", value or "")[:limit]


def clean_detail(value, limit=300):
    """Buang karakter kontrol agar satu entri audit tidak bisa memalsukan entri lain."""
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(value or ""))[:limit]


def escape_like(value):
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def audit_hash(prev_hash, rec):
    """HMAC-SHA256 atas entri sebelumnya + isi entri; kunci diturunkan dari SECRET_KEY."""
    payload = json.dumps([prev_hash, *rec], ensure_ascii=True, separators=(",", ":"))
    return hmac.new(AUDIT_KEY, payload.encode(), hashlib.sha256).hexdigest()


def append_audit(path, rec):
    """Tambah satu entri ke rantai audit secara atomik (satu penulis pada satu waktu)."""
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        try:
            last = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
            prev = last[0] if last else GENESIS_HASH
            conn.execute(
                "INSERT INTO audit_log (waktu, event, tingkat, username, role, ip, metode, "
                "path, detail, user_agent, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (*rec, prev, audit_hash(prev, rec)),
            )
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()


def verify_audit_chain(conn):
    """Periksa seluruh rantai. Mengembalikan (utuh, jumlah_entri, id_bermasalah)."""
    prev, count = GENESIS_HASH, 0
    rows = conn.execute(
        "SELECT id, waktu, event, tingkat, username, role, ip, metode, path, detail, "
        "user_agent, prev_hash, hash FROM audit_log ORDER BY id"
    )
    for row in rows:
        expected = audit_hash(prev, tuple(row[1:11]))
        if row[11] != prev or not hmac.compare_digest(row[12], expected):
            return False, count, row[0]
        prev = row[12]
        count += 1
    return True, count, None


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def audit(event, level=logging.INFO, detail="", username=None, role=None):
    """Catat peristiwa keamanan ke stdout dan ke tabel audit_log (tahan-ubah)."""
    user = g.get("user")
    if username is None:
        username = user["username"] if user else "anonim"
    if role is None:
        role = user["role"] if user else "-"
    username = clean_for_log(username)
    detail = clean_detail(detail)
    rec = (
        now_utc(),
        event,
        logging.getLevelName(level),
        username,
        role,
        request.remote_addr or "-",
        request.method,
        clean_detail(request.path, 200),
        detail,
        clean_detail(request.headers.get("User-Agent", "-"), 120),
    )
    logger.log(level, "%s username=%s %s ip=%s", event, username, detail, rec[5])
    try:
        append_audit(current_app.config["DATABASE"], rec)
    except sqlite3.Error:
        logger.exception("AUDIT_GAGAL_TULIS event=%s", event)


def init_db(path, accounts, seed_sample):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    conn = sqlite3.connect(path)
    pending = []
    try:
        conn.executescript(SCHEMA)
        for username, password, role in accounts:
            exists = conn.execute(
                "SELECT id, password_hash, role FROM users WHERE username = ?", (username,)
            ).fetchone()
            if exists and exists[2] == role and not check_password_hash(exists[1], password):
                # Password di environment berubah: terapkan ke database
                conn.execute(
                    "UPDATE users SET password_hash = ? WHERE id = ?",
                    (generate_password_hash(password), exists[0]),
                )
                logger.info("Password disinkronkan dari environment username=%s", clean_for_log(username))
                pending.append((clean_for_log(username), role, "PASSWORD_DISINKRONKAN"))
            if not exists:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                    (username, generate_password_hash(password), role),
                )
                logger.info("Akun awal dibuat username=%s role=%s", clean_for_log(username), role)
                pending.append((clean_for_log(username), role, "AKUN_AWAL_DIBUAT"))
        if seed_sample:
            count = conn.execute("SELECT COUNT(*) FROM barang").fetchone()[0]
            if count == 0:
                conn.executemany(
                    "INSERT INTO barang (kode, nama, kategori, stok, stok_minimum, lokasi) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    SAMPLE_BARANG,
                )
        conn.commit()
    finally:
        conn.close()
    for username, role, event in pending:
        append_audit(
            path,
            (now_utc(), event, "INFO", "sistem", "-", "-", "-", "-",
             f"username={username} role={role}", "-"),
        )


def is_locked(key):
    entry = _failed_logins.get(key)
    return bool(entry and entry["until"] > time.time())


def register_failure(key):
    now = time.time()
    if len(_failed_logins) > 1000:
        for k in [k for k, v in _failed_logins.items() if v["until"] < now and v["count"] < MAX_FAILS]:
            _failed_logins.pop(k, None)
    entry = _failed_logins.get(key, {"count": 0, "until": 0})
    entry["count"] += 1
    if entry["count"] >= MAX_FAILS:
        entry["until"] = now + LOCK_SECONDS
        entry["count"] = 0
    _failed_logins[key] = entry


def parse_barang(form):
    """Validasi input form barang. Mengembalikan (nilai, error)."""
    values = {
        key: form.get(key, "").strip()
        for key in ("kode", "nama", "kategori", "lokasi", "stok", "stok_minimum")
    }
    values["kode"] = values["kode"].upper()
    errors = {}

    if not KODE_RE.match(values["kode"]):
        errors["kode"] = "Kode 1-32 karakter: huruf, angka, titik, garis bawah, atau tanda hubung."
    for key, label, maxlen in (
        ("nama", "Nama barang", 100),
        ("kategori", "Kategori", 50),
        ("lokasi", "Lokasi penyimpanan", 100),
    ):
        text = values[key]
        if not text:
            errors[key] = f"{label} wajib diisi."
        elif len(text) > maxlen:
            errors[key] = f"{label} maksimal {maxlen} karakter."
        elif any(ord(ch) < 32 for ch in text):
            errors[key] = f"{label} mengandung karakter yang tidak diizinkan."
    for key, label in (("stok", "Stok"), ("stok_minimum", "Stok minimum")):
        if not ANGKA_RE.match(values[key]):
            errors[key] = f"{label} harus bilangan bulat 0 sampai 9999999."

    if not errors:
        values["stok"] = int(values["stok"])
        values["stok_minimum"] = int(values["stok_minimum"])
    return values, errors


def create_app():
    configure_logging()
    config = read_config()
    global AUDIT_KEY
    AUDIT_KEY = hashlib.sha256(b"inventaris-audit-v1:" + config["secret_key"].encode()).digest()
    init_db(config["database"], config["accounts"], config["seed_sample"])

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=config["secret_key"],
        DATABASE=config["database"],
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=config["cookie_secure"],
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=64 * 1024,
    )

    # ---------- Database ----------
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA foreign_keys = ON")
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    # ---------- CSRF ----------
    def csrf_token():
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_urlsafe(32)
        return session["_csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    def verify_csrf():
        sent = request.form.get("_csrf", "").encode()
        expected = session.get("_csrf", "").encode()
        if not expected or not secrets.compare_digest(sent, expected):
            audit("CSRF_DITOLAK", logging.WARNING, "token CSRF tidak valid atau tidak ada")
            abort(400)

    # ---------- Sesi dan otorisasi ----------
    @app.before_request
    def load_user():
        g.user = None
        uid = session.get("uid")
        if uid is not None:
            row = get_db().execute(
                "SELECT id, username, role FROM users WHERE id = ?", (uid,)
            ).fetchone()
            if row is None:
                session.clear()
            else:
                g.user = row

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("login"))
            return view(*args, **kwargs)

        return wrapped

    def admin_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                return redirect(url_for("admin_login"))
            if g.user["role"] != "admin":
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; img-src 'self' data:; "
            "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if g.get("user") is not None or request.endpoint in ("login", "admin_login"):
            response.headers["Cache-Control"] = "no-store"
        return response

    # ---------- Penanganan error ----------
    @app.errorhandler(403)
    def forbidden(_error):
        audit("AKSES_DITOLAK_403", logging.WARNING, "role tidak memiliki izin untuk rute ini")
        return render_template("403.html"), 403

    def simple_error(code, title, message):
        return render_template("error.html", code=code, title=title, message=message), code

    @app.errorhandler(400)
    def bad_request(_error):
        return simple_error(400, "Permintaan tidak valid", "Muat ulang halaman, lalu ulangi tindakan.")

    @app.errorhandler(404)
    def not_found(_error):
        return simple_error(404, "Halaman tidak ditemukan", "Alamat yang dibuka tidak tersedia.")

    @app.errorhandler(405)
    def method_not_allowed(_error):
        return simple_error(405, "Metode tidak diizinkan", "Rute ini tidak menerima metode permintaan tersebut.")

    @app.errorhandler(413)
    def too_large(_error):
        return simple_error(413, "Permintaan terlalu besar", "Ukuran data yang dikirim melebihi batas.")

    @app.errorhandler(500)
    def server_error(_error):
        return simple_error(500, "Kesalahan server", "Terjadi kesalahan internal. Coba lagi beberapa saat.")

    # ---------- Rute umum ----------
    @app.get("/healthz")
    def healthz():
        return "ok", 200, {"Content-Type": "text/plain; charset=utf-8"}

    PORTALS = {
        "user": {"title": "Masuk sebagai user", "hint": "Untuk akun user: melihat dan mencari data inventaris.",
                 "endpoint": "login", "other": "admin_login", "other_label": "Masuk sebagai admin"},
        "admin": {"title": "Masuk sebagai admin", "hint": "Untuk akun admin: mengelola data inventaris.",
                  "endpoint": "admin_login", "other": "login", "other_label": "Masuk sebagai user"},
    }

    def render_login(portal, error=None, username="", status=200):
        info = PORTALS[portal]
        return render_template(
            "login.html",
            portal=portal,
            title=info["title"],
            hint=info["hint"],
            action=url_for(info["endpoint"]),
            other_url=url_for(info["other"]),
            other_label=info["other_label"],
            error=error,
            username=username,
        ), status

    def handle_login(portal):
        if g.user is not None:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_login(portal)

        verify_csrf()
        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")[:256]
        key = (request.remote_addr, username.lower(), portal)

        if is_locked(key):
            audit("LOGIN_DIBLOKIR", logging.WARNING, f"portal={portal}", username=username)
            return render_login(
                portal,
                "Terlalu banyak percobaan gagal. Coba lagi dalam beberapa menit.",
                username,
                429,
            )

        row = get_db().execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        valid = check_password_hash(row["password_hash"] if row else _DUMMY_HASH, password)

        if row is not None and valid and row["role"] == portal:
            _failed_logins.pop(key, None)
            session.clear()
            session.permanent = True
            session["uid"] = row["id"]
            audit("LOGIN_BERHASIL", logging.INFO, f"portal={portal}", username=row["username"], role=row["role"])
            return redirect(url_for("dashboard"))

        register_failure(key)
        reason = "salah_portal" if (row is not None and valid) else "kredensial"
        audit("LOGIN_GAGAL", logging.WARNING, f"portal={portal} alasan={reason}", username=username)
        return render_login(portal, "Username atau password salah.", username, 401)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        return handle_login("user")

    @app.route("/admin/login", methods=["GET", "POST"])
    def admin_login():
        return handle_login("admin")

    @app.post("/logout")
    @login_required
    def logout():
        verify_csrf()
        audit("LOGOUT", logging.INFO, "sesi diakhiri")
        target = "admin_login" if g.user["role"] == "admin" else "login"
        session.clear()
        return redirect(url_for(target))

    def fetch_inventory():
        """Query bersama untuk kedua dashboard: data terfilter, metrik, dan daftar kategori."""
        db = get_db()
        q = request.args.get("q", "").strip()[:100]
        kategori = request.args.get("kategori", "").strip()[:50]

        clauses, params = [], []
        if q:
            escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{escaped}%"
            clauses.append(
                "(kode LIKE ? ESCAPE '\\' OR nama LIKE ? ESCAPE '\\' OR lokasi LIKE ? ESCAPE '\\')"
            )
            params += [like, like, like]
        if kategori:
            clauses.append("kategori = ?")
            params.append(kategori)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        items = db.execute(
            "SELECT id, kode, nama, kategori, stok, stok_minimum, lokasi, diperbarui "
            f"FROM barang {where} ORDER BY kode",
            params,
        ).fetchall()
        metrics = db.execute(
            "SELECT COUNT(*) AS jenis, COALESCE(SUM(stok), 0) AS unit, "
            "COUNT(DISTINCT kategori) AS kategori, "
            "COALESCE(SUM(CASE WHEN stok <= stok_minimum THEN 1 ELSE 0 END), 0) AS menipis "
            "FROM barang"
        ).fetchone()
        categories = [
            r["kategori"]
            for r in db.execute("SELECT DISTINCT kategori FROM barang ORDER BY kategori")
        ]
        return {
            "items": items,
            "metrics": metrics,
            "categories": categories,
            "q": q,
            "kategori": kategori,
        }

    @app.get("/")
    @login_required
    def dashboard():
        """Pengarah: setiap role dikirim ke dashboard miliknya."""
        if g.user["role"] == "admin":
            return redirect(url_for("admin_dashboard"))
        return redirect(url_for("user_dashboard"))

    @app.get("/dashboard")
    @login_required
    def user_dashboard():
        """Dashboard user: hanya baca (ringkasan, pencarian, filter, daftar)."""
        if g.user["role"] == "admin":
            return redirect(url_for("admin_dashboard"))
        return render_template("dashboard_user.html", **fetch_inventory())

    @app.get("/admin/dashboard")
    @admin_required
    def admin_dashboard():
        """Dashboard admin: ringkasan, daftar restock, serta kelola data (CRUD)."""
        data = fetch_inventory()
        data["restock"] = get_db().execute(
            "SELECT id, kode, nama, stok, stok_minimum FROM barang "
            "WHERE stok <= stok_minimum ORDER BY (stok - stok_minimum), kode LIMIT 5"
        ).fetchall()
        return render_template("dashboard_admin.html", **data)

    # ---------- Rute admin ----------
    @app.route("/admin/tambah", methods=["GET", "POST"])
    @admin_required
    def admin_tambah():
        if request.method == "GET":
            return render_template(
                "form.html", mode="tambah", values={"stok": "0", "stok_minimum": "0"}, errors={}
            )

        verify_csrf()
        values, errors = parse_barang(request.form)
        if not errors:
            try:
                db = get_db()
                cur = db.execute(
                    "INSERT INTO barang (kode, nama, kategori, stok, stok_minimum, lokasi) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        values["kode"],
                        values["nama"],
                        values["kategori"],
                        values["stok"],
                        values["stok_minimum"],
                        values["lokasi"],
                    ),
                )
                db.commit()
            except sqlite3.IntegrityError:
                errors["kode"] = "Kode barang sudah dipakai."
            else:
                audit(
                    "BARANG_TAMBAH",
                    logging.INFO,
                    f"id={cur.lastrowid} kode={values['kode']} nama={values['nama']} stok={values['stok']}",
                )
                flash(f"Barang {values['kode']} ditambahkan.", "ok")
                return redirect(url_for("admin_dashboard"))
        return render_template("form.html", mode="tambah", values=values, errors=errors), 400

    @app.route("/admin/edit/<int:barang_id>", methods=["GET", "POST"])
    @admin_required
    def admin_edit(barang_id):
        db = get_db()
        row = db.execute("SELECT * FROM barang WHERE id = ?", (barang_id,)).fetchone()
        if row is None:
            abort(404)

        if request.method == "GET":
            values = {k: str(row[k]) for k in ("kode", "nama", "kategori", "lokasi", "stok", "stok_minimum")}
            return render_template(
                "form.html", mode="edit", barang_id=barang_id, values=values, errors={}
            )

        verify_csrf()
        values, errors = parse_barang(request.form)
        if not errors:
            try:
                db.execute(
                    "UPDATE barang SET kode = ?, nama = ?, kategori = ?, stok = ?, "
                    "stok_minimum = ?, lokasi = ?, diperbarui = datetime('now') WHERE id = ?",
                    (
                        values["kode"],
                        values["nama"],
                        values["kategori"],
                        values["stok"],
                        values["stok_minimum"],
                        values["lokasi"],
                        barang_id,
                    ),
                )
                db.commit()
            except sqlite3.IntegrityError:
                errors["kode"] = "Kode barang sudah dipakai."
            else:
                changes = [
                    f"{k}: {row[k]} -> {values[k]}"
                    for k in ("kode", "nama", "kategori", "lokasi", "stok", "stok_minimum")
                    if str(row[k]) != str(values[k])
                ]
                audit(
                    "BARANG_UBAH",
                    logging.INFO,
                    f"id={barang_id} " + ("; ".join(changes) or "tanpa perubahan nilai"),
                )
                flash(f"Barang {values['kode']} diperbarui.", "ok")
                return redirect(url_for("admin_dashboard"))
        return render_template(
            "form.html", mode="edit", barang_id=barang_id, values=values, errors=errors
        ), 400

    @app.route("/admin/hapus/<int:barang_id>", methods=["GET", "POST"])
    @admin_required
    def admin_hapus(barang_id):
        db = get_db()
        row = db.execute("SELECT id, kode, nama FROM barang WHERE id = ?", (barang_id,)).fetchone()
        if row is None:
            abort(404)

        if request.method == "GET":
            return render_template("hapus.html", item=row)

        verify_csrf()
        db.execute("DELETE FROM barang WHERE id = ?", (barang_id,))
        db.commit()
        audit("BARANG_HAPUS", logging.INFO, f"id={barang_id} kode={row['kode']} nama={row['nama']}")
        flash(f"Barang {row['kode']} dihapus.", "ok")
        return redirect(url_for("admin_dashboard"))

    @app.get("/admin/audit")
    @admin_required
    def admin_audit():
        db = get_db()
        event = request.args.get("event", "").strip()[:40]
        q = request.args.get("q", "").strip()[:64]
        try:
            hal = min(max(int(request.args.get("hal", "1")), 1), 100000)
        except ValueError:
            hal = 1

        clauses, params = [], []
        if event:
            clauses.append("event = ?")
            params.append(event)
        if q:
            like = f"%{escape_like(q)}%"
            clauses.append("(username LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\' OR detail LIKE ? ESCAPE '\\')")
            params += [like, like, like]
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        total = db.execute(f"SELECT COUNT(*) FROM audit_log {where}", params).fetchone()[0]
        rows = db.execute(
            "SELECT id, waktu, event, tingkat, username, role, ip, metode, path, detail "
            f"FROM audit_log {where} ORDER BY id DESC LIMIT ? OFFSET ?",
            [*params, AUDIT_PAGE_SIZE, (hal - 1) * AUDIT_PAGE_SIZE],
        ).fetchall()
        events = [r[0] for r in db.execute("SELECT DISTINCT event FROM audit_log ORDER BY event")]
        utuh, jumlah, id_rusak = verify_audit_chain(db)
        audit("AUDIT_DILIHAT", logging.INFO, f"halaman={hal} event={clean_for_log(event)}")
        return render_template(
            "audit.html",
            rows=rows,
            events=events,
            event=event,
            q=q,
            hal=hal,
            total=total,
            ada_berikutnya=hal * AUDIT_PAGE_SIZE < total,
            utuh=utuh,
            jumlah=jumlah,
            id_rusak=id_rusak,
        )

    return app


try:
    app = create_app()
except ConfigError as exc:
    sys.stderr.write(f"Konfigurasi tidak valid: {exc}\n")
    sys.exit(1)

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), debug=False)
