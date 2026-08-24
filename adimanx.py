import os
import re
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta
from functools import wraps
from urllib.parse import urlparse

from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template_string,
    request,
    send_from_directory,
    session,
    url_for,
)
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename


# =========================================================
# CONFIG
# =========================================================

BASE = os.path.dirname(os.path.abspath(__file__))

DB = os.path.join(BASE, "adimanx.db")
UPLOADS = os.path.join(BASE, "uploads")

os.makedirs(UPLOADS, exist_ok=True)


app = Flask(__name__)


SECRET_KEY = os.environ.get("SECRET_KEY")
ADMIN_USER = os.environ.get("ADMIN_USER", "adimanx")
ADMIN_PASSWORD_HASH = os.environ.get("ADMIN_PASSWORD_HASH")


if not SECRET_KEY:
    raise RuntimeError(
        "SECRET_KEY is missing. "
        "Set a strong random SECRET_KEY environment variable."
    )


if not ADMIN_PASSWORD_HASH:
    raise RuntimeError(
        "ADMIN_PASSWORD_HASH is missing. "
        "Set ADMIN_PASSWORD_HASH environment variable."
    )


app.secret_key = SECRET_KEY


# ---------------------------------------------------------
# HOST SECURITY
# ---------------------------------------------------------
#
# Production:
#
# export ALLOWED_HOSTS="example.com,www.example.com"
#
# Local development:
#
# leave ALLOWED_HOSTS empty.
#

allowed_hosts = os.environ.get("ALLOWED_HOSTS", "").strip()

if allowed_hosts:
    app.config["TRUSTED_HOSTS"] = [
        host.strip()
        for host in allowed_hosts.split(",")
        if host.strip()
    ]


# ---------------------------------------------------------
# APP SECURITY CONFIG
# ---------------------------------------------------------

app.config.update(
    MAX_CONTENT_LENGTH=80 * 1024 * 1024,

    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",

    # IMPORTANT:
    # Set HTTPS=1 only when the application is actually served
    # through HTTPS.
    SESSION_COOKIE_SECURE=(
        os.environ.get("HTTPS", "0") == "1"
    ),

    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),

    PROPAGATE_EXCEPTIONS=False,
)


# =========================================================
# FILE TYPES / LIMITS
# =========================================================

IMAGE_EXTENSIONS = {
    "png",
    "jpg",
    "jpeg",
    "gif",
    "webp",
}

VIDEO_EXTENSIONS = {
    "mp4",
    "webm",
    "ogg",
    "mov",
}


MAX_IMAGE_SIZE = 8 * 1024 * 1024
MAX_VIDEO_SIZE = 80 * 1024 * 1024


# =========================================================
# DATABASE
# =========================================================

def db():
    con = sqlite3.connect(
        DB,
        timeout=10,
    )

    con.row_factory = sqlite3.Row

    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA journal_mode = WAL")
    con.execute("PRAGMA busy_timeout = 10000")
    con.execute("PRAGMA synchronous = NORMAL")

    return con


def init_db():
    con = db()

    try:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                tech_stack TEXT,
                image_path TEXT,
                github_url TEXT,
                demo_url TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS posts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                image_path TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS videos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                video_path TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                visitor_name TEXT NOT NULL,
                comment_text TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                ip TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL DEFAULT 0,
                first_attempt INTEGER NOT NULL,
                blocked_until INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS comment_rate_limits (
                ip TEXT PRIMARY KEY,
                last_comment INTEGER NOT NULL DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_projects_id
            ON projects(id);

            CREATE INDEX IF NOT EXISTS idx_posts_id
            ON posts(id);

            CREATE INDEX IF NOT EXISTS idx_videos_id
            ON videos(id);

            CREATE INDEX IF NOT EXISTS idx_comments_id
            ON comments(id);
            """
        )

        con.commit()

    finally:
        con.close()


def now():
    return datetime.now().strftime(
        "%Y/%m/%d %H:%M"
    )


init_db()


# =========================================================
# SECURITY
# =========================================================

def get_csrf_token():
    token = session.get("csrf_token")

    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token

    return token


def verify_csrf():
    sent = request.form.get("csrf_token")
    real = session.get("csrf_token")

    if not sent or not real:
        abort(400)

    if not secrets.compare_digest(
        sent,
        real,
    ):
        abort(400)


@app.context_processor
def security_helpers():
    return {
        "csrf_token": get_csrf_token,
    }


def clean_text(value, max_length):
    value = value or ""
    value = value.strip()

    return value[:max_length]


def valid_url(value):
    value = clean_text(value, 500)

    if not value:
        return ""

    try:
        parsed = urlparse(value)
    except Exception:
        return ""

    if parsed.scheme not in {
        "http",
        "https",
    }:
        return ""

    if not parsed.netloc:
        return ""

    # Prevent control characters.
    if any(
        ord(char) < 32
        for char in value
    ):
        return ""

    return value


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):

        if not session.get("admin"):
            return redirect(
                url_for("login")
            )

        # Refresh permanent session timeout.
        session.permanent = True

        return function(
            *args,
            **kwargs,
        )

    return wrapper


# =========================================================
# SECURITY HEADERS
# =========================================================

@app.after_request
def security_headers(response):

    response.headers["X-Content-Type-Options"] = (
        "nosniff"
    )

    response.headers["X-Frame-Options"] = (
        "DENY"
    )

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), "
        "microphone=(), "
        "geolocation=(), "
        "payment=(), "
        "usb=()"
    )

    response.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains"
    )

    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "media-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "script-src 'self'; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )

    # Prevent browser/proxy caching of authenticated pages.
    if request.path.startswith("/admin"):
        response.headers["Cache-Control"] = (
            "no-store, no-cache, must-revalidate, max-age=0"
        )

        response.headers["Pragma"] = "no-cache"

    return response


# =========================================================
# FILE SECURITY
# =========================================================

def file_signature_is_valid(
    path,
    extension,
):
    """
    Basic magic-byte/content signature validation.

    This is stronger than checking only the filename extension.
    """

    try:
        with open(path, "rb") as file:
            header = file.read(32)

    except OSError:
        return False


    # -----------------------------------------------------
    # Images
    # -----------------------------------------------------

    if extension in {"jpg", "jpeg"}:
        return header.startswith(
            b"\xff\xd8\xff"
        )


    if extension == "png":
        return header.startswith(
            b"\x89PNG\r\n\x1a\n"
        )


    if extension == "gif":
        return header.startswith(
            (b"GIF87a", b"GIF89a")
        )


    if extension == "webp":
        return (
            len(header) >= 12
            and header[0:4] == b"RIFF"
            and header[8:12] == b"WEBP"
        )


    # -----------------------------------------------------
    # Videos
    # -----------------------------------------------------

    if extension in {"mp4", "mov"}:

        # MP4/MOV normally contain "ftyp" near the beginning.
        return (
            len(header) >= 12
            and header[4:8] == b"ftyp"
        )


    if extension == "ogg":
        return header.startswith(
            b"OggS"
        )


    if extension == "webm":
        # EBML header.
        return header.startswith(
            b"\x1a\x45\xdf\xa3"
        )


    return False


def save_file(
    file_storage,
    allowed_extensions,
    max_size,
):
    if not file_storage:
        return None

    if not file_storage.filename:
        return None

    original = secure_filename(
        file_storage.filename
    )

    if not original:
        return None

    if "." not in original:
        return None

    extension = original.rsplit(
        ".",
        1,
    )[1].lower()

    if extension not in allowed_extensions:
        return None

    filename = (
        uuid.uuid4().hex
        + "."
        + extension
    )

    destination = os.path.join(
        UPLOADS,
        filename,
    )

    upload_dir = os.path.realpath(
        UPLOADS
    )

    try:
        file_storage.save(destination)

        real_destination = os.path.realpath(
            destination
        )

        # Path traversal defense.
        if not real_destination.startswith(
            upload_dir + os.sep
        ):
            raise ValueError(
                "Invalid upload path"
            )

        if not os.path.isfile(
            real_destination
        ):
            raise ValueError(
                "Upload failed"
            )

        file_size = os.path.getsize(
            real_destination
        )

        if file_size <= 0:
            raise ValueError(
                "Empty file"
            )

        if file_size > max_size:
            raise ValueError(
                "File too large"
            )

        if not file_signature_is_valid(
            real_destination,
            extension,
        ):
            raise ValueError(
                "Invalid file signature"
            )

        return filename

    except Exception:

        try:
            if os.path.isfile(destination):
                os.remove(destination)

        except OSError:
            pass

        return None


def remove_file(filename):
    if not filename:
        return

    filename = secure_filename(
        filename
    )

    if not filename:
        return

    path = os.path.join(
        UPLOADS,
        filename,
    )

    upload_dir = os.path.realpath(
        UPLOADS
    )

    real_path = os.path.realpath(
        path
    )

    if not real_path.startswith(
        upload_dir + os.sep
    ):
        return

    if os.path.isfile(real_path):

        try:
            os.remove(real_path)

        except OSError:
            pass


# =========================================================
# DATABASE HELPERS
# =========================================================

ALLOWED_TABLES = {
    "projects",
    "posts",
    "videos",
    "comments",
}


def all_rows(table):

    if table not in ALLOWED_TABLES:
        raise ValueError(
            "Invalid table"
        )

    con = db()

    try:
        rows = con.execute(
            f"""
            SELECT *
            FROM {table}
            ORDER BY id DESC
            """
        ).fetchall()

        return rows

    finally:
        con.close()


# =========================================================
# LOGIN RATE LIMIT
# =========================================================

LOGIN_WINDOW = 15 * 60
LOGIN_MAX_ATTEMPTS = 5
LOGIN_BLOCK_TIME = 15 * 60


def client_ip():
    """
    Do NOT blindly trust X-Forwarded-For.
    request.remote_addr is used unless you deliberately
    configure a trusted reverse proxy.
    """

    return request.remote_addr or "unknown"


def login_is_blocked(ip):

    current = int(
        datetime.now().timestamp()
    )

    con = db()

    try:
        row = con.execute(
            """
            SELECT *
            FROM login_attempts
            WHERE ip = ?
            """,
            (ip,),
        ).fetchone()

        if not row:
            return False

        if row["blocked_until"] > current:
            return True

        if (
            current - row["first_attempt"]
            > LOGIN_WINDOW
        ):
            con.execute(
                """
                DELETE FROM login_attempts
                WHERE ip = ?
                """,
                (ip,),
            )

            con.commit()

            return False

        return False

    finally:
        con.close()


def record_login_failure(ip):

    current = int(
        datetime.now().timestamp()
    )

    con = db()

    try:
        row = con.execute(
            """
            SELECT *
            FROM login_attempts
            WHERE ip = ?
            """,
            (ip,),
        ).fetchone()

        if not row:

            con.execute(
                """
                INSERT INTO login_attempts (
                    ip,
                    attempts,
                    first_attempt,
                    blocked_until
                )
                VALUES (?, ?, ?, ?)
                """,
                (
                    ip,
                    1,
                    current,
                    0,
                ),
            )

        else:

            if (
                current - row["first_attempt"]
                > LOGIN_WINDOW
            ):

                con.execute(
                    """
                    UPDATE login_attempts
                    SET attempts = 1,
                        first_attempt = ?,
                        blocked_until = 0
                    WHERE ip = ?
                    """,
                    (
                        current,
                        ip,
                    ),
                )

            else:

                attempts = (
                    row["attempts"] + 1
                )

                blocked_until = 0

                if attempts >= LOGIN_MAX_ATTEMPTS:
                    blocked_until = (
                        current
                        + LOGIN_BLOCK_TIME
                    )

                con.execute(
                    """
                    UPDATE login_attempts
                    SET attempts = ?,
                        blocked_until = ?
                    WHERE ip = ?
                    """,
                    (
                        attempts,
                        blocked_until,
                        ip,
                    ),
                )

        con.commit()

    finally:
        con.close()


def clear_login_failures(ip):

    con = db()

    try:
        con.execute(
            """
            DELETE FROM login_attempts
            WHERE ip = ?
            """,
            (ip,),
        )

        con.commit()

    finally:
        con.close()


# =========================================================
# COMMENT RATE LIMIT
# =========================================================

COMMENT_COOLDOWN = 20


def comment_is_rate_limited(ip):

    current = int(
        datetime.now().timestamp()
    )

    con = db()

    try:
        row = con.execute(
            """
            SELECT last_comment
            FROM comment_rate_limits
            WHERE ip = ?
            """,
            (ip,),
        ).fetchone()

        if not row:
            return False

        return (
            current - row["last_comment"]
            < COMMENT_COOLDOWN
        )

    finally:
        con.close()


def record_comment(ip):

    current = int(
        datetime.now().timestamp()
    )

    con = db()

    try:

        con.execute(
            """
            INSERT INTO comment_rate_limits (
                ip,
                last_comment
            )
            VALUES (?, ?)
            ON CONFLICT(ip)
            DO UPDATE SET
                last_comment = excluded.last_comment
            """,
            (
                ip,
                current,
            ),
        )

        con.commit()

    finally:
        con.close()


# =========================================================
# CSS
# =========================================================

CSS = """
:root {
    --bg: #07061a;
    --card: rgba(22,16,48,.82);
    --line: rgba(140,110,255,.28);
    --blue: #4ea2ff;
    --purple: #9b6bff;
    --text: #eef2ff;
    --muted: #b7b4d6;
}

* {
    box-sizing: border-box;
    margin: 0;
    padding: 0;
}

body {
    font-family: Tahoma, Arial, sans-serif;
    background:
        radial-gradient(
            800px 400px at 10% -10%,
            rgba(78,162,255,.22),
            transparent 50%
        ),
        radial-gradient(
            700px 400px at 100% 0,
            rgba(155,107,255,.28),
            transparent 45%
        ),
        var(--bg);
    color: var(--text);
    min-height: 100vh;
}

.wrap {
    width: min(1100px, calc(100% - 28px));
    margin: auto;
}

.nav {
    position: sticky;
    top: 0;
    z-index: 10;
    background: rgba(7,6,26,.80);
    border-bottom: 1px solid var(--line);
    backdrop-filter: blur(12px);
}

.nav-in {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 15px;
    padding: 12px 0;
}

.logo {
    font-weight: 800;
    white-space: nowrap;
    background: linear-gradient(
        90deg,
        var(--blue),
        var(--purple)
    );
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
}

a {
    color: #9ec8ff;
    text-decoration: none;
}

a:hover {
    text-decoration: underline;
}

.hero {
    padding: 56px 0 28px;
}

h1 {
    font-size: clamp(28px, 7vw, 56px);
}

h1 span {
    background: linear-gradient(
        90deg,
        var(--blue),
        var(--purple)
    );
    -webkit-background-clip: text;
    background-clip: text;
    color: transparent;
}

h2 {
    margin-bottom: 12px;
}

h3 {
    margin-bottom: 6px;
}

.lead {
    color: var(--muted);
    margin: 10px 0 16px;
}

.stats {
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
}

.stat,
.card,
.panel {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 16px;
}

.stat {
    padding: 12px 14px;
    min-width: 110px;
}

.stat b {
    display: block;
    font-size: 22px;
}

section {
    padding: 26px 0;
}

.grid {
    display: grid;
    grid-template-columns:
        repeat(
            auto-fill,
            minmax(240px, 1fr)
        );
    gap: 12px;
}

.card {
    overflow: hidden;
}

.card img,
.card video {
    width: 100%;
    height: 170px;
    object-fit: cover;
    background: #140b2e;
    display: block;
}

.card .b {
    padding: 12px;
}

.muted {
    color: var(--muted);
}

.empty {
    border: 1px dashed var(--line);
    border-radius: 16px;
    padding: 22px;
    text-align: center;
    color: var(--muted);
}

input,
textarea {
    width: 100%;
    background: #0c0a22;
    color: #fff;
    border: 1px solid var(--line);
    border-radius: 10px;
    padding: 10px;
    margin: 6px 0 10px;
    font-family: inherit;
}

button {
    border: 0;
    border-radius: 10px;
    padding: 10px 14px;
    font-weight: 800;
    color: #fff;
    background: linear-gradient(
        90deg,
        #3b82f6,
        #7c3aed
    );
    font-family: inherit;
    cursor: pointer;
}

button:hover {
    opacity: .9;
}

.danger {
    background: #8b1e3f;
}

.flash {
    margin: 8px 0;
    padding: 10px;
    border-radius: 10px;
    background: rgba(78,162,255,.15);
}

.comment {
    background: var(--card);
    border: 1px solid var(--line);
    border-radius: 14px;
    padding: 12px;
    margin-top: 10px;
}

.comment p {
    margin-top: 5px;
    overflow-wrap: anywhere;
}

footer {
    text-align: center;
    color: var(--muted);
    padding: 24px;
}

.row {
    display: flex;
    justify-content: space-between;
    gap: 8px;
    align-items: flex-start;
}

.panel {
    padding: 16px;
    margin: 12px 0;
}

@media (max-width: 700px) {

    .nav-in {
        align-items: flex-start;
        flex-direction: column;
    }

    .row {
        flex-direction: column;
    }
}
"""


# =========================================================
# INDEX PAGE
# =========================================================

INDEX = """
<!doctype html>

<html lang="ar" dir="rtl">

<head>

<meta charset="utf-8">

<meta
    name="viewport"
    content="width=device-width,initial-scale=1"
>

<meta
    name="referrer"
    content="strict-origin-when-cross-origin"
>

<title>adimanx AI</title>

<style>
{{ css|safe }}
</style>

</head>

<body>

<nav class="nav">

<div class="wrap nav-in">

<div class="logo">
adimanx AI
</div>

<div>
<a href="#projects">المشاريع</a>
 ·
<a href="#posts">البوستات</a>
 ·
<a href="#videos">الفيديوهات</a>
 ·
<a href="#comments">تعليق</a>
 ·
<a href="/login">أدمن</a>
</div>

</div>

</nav>


<header class="wrap hero">

<h1>
مرحباً، أنا
<span>adimanx AI</span>
</h1>

<p class="lead">
أتعلم بايثون والذكاء الاصطناعي وأبني مشاريع وأنظمة AI Agents.
</p>

<div class="stats">

<div class="stat">
<b>{{ projects|length }}</b>
<span class="muted">مشروع</span>
</div>

<div class="stat">
<b>{{ posts|length }}</b>
<span class="muted">بوست</span>
</div>

<div class="stat">
<b>{{ videos|length }}</b>
<span class="muted">فيديو</span>
</div>

<div class="stat">
<b>{{ comments|length }}</b>
<span class="muted">تعليق</span>
</div>

</div>

</header>


<main class="wrap">


<section id="projects">

<h2>المشاريع</h2>

{% if projects %}

<div class="grid">

{% for item in projects %}

<article class="card">

{% if item.image_path %}

<img
    src="{{ url_for('file', name=item.image_path) }}"
    alt="{{ item.title }}"
    loading="lazy"
>

{% endif %}

<div class="b">

<h3>{{ item.title }}</h3>

<p class="muted">
{{ item.description or '' }}
</p>

{% if item.tech_stack %}

<p class="muted">
التقنيات: {{ item.tech_stack }}
</p>

{% endif %}

{% if item.github_url %}

<a
    href="{{ item.github_url }}"
    target="_blank"
    rel="noopener noreferrer"
>
GitHub
</a>

{% endif %}

{% if item.demo_url %}

 ·

<a
    href="{{ item.demo_url }}"
    target="_blank"
    rel="noopener noreferrer"
>
تجربة
</a>

{% endif %}

</div>

</article>

{% endfor %}

</div>

{% else %}

<div class="empty">
لا توجد مشاريع بعد.
</div>

{% endif %}

</section>


<section id="posts">

<h2>البوستات</h2>

{% if posts %}

<div class="grid">

{% for item in posts %}

<article class="card">

{% if item.image_path %}

<img
    src="{{ url_for('file', name=item.image_path) }}"
    alt="{{ item.title }}"
    loading="lazy"
>

{% endif %}

<div class="b">

<h3>{{ item.title }}</h3>

<p class="muted">
{{ item.content }}
</p>

</div>

</article>

{% endfor %}

</div>

{% else %}

<div class="empty">
لا توجد بوستات بعد.
</div>

{% endif %}

</section>


<section id="videos">

<h2>الفيديوهات</h2>

{% if videos %}

<div class="grid">

{% for item in videos %}

<article class="card">

<video
    controls
    preload="metadata"
    src="{{ url_for('file', name=item.video_path) }}"
></video>

<div class="b">

<h3>{{ item.title }}</h3>

<p class="muted">
{{ item.description or '' }}
</p>

</div>

</article>

{% endfor %}

</div>

{% else %}

<div class="empty">
لا توجد فيديوهات بعد.
</div>

{% endif %}

</section>


<section id="comments">

<h2>تعليقات الزوار</h2>


{% for category, message in
    get_flashed_messages(with_categories=true)
%}

<div class="flash">
{{ message }}
</div>

{% endfor %}


<form
    method="post"
    action="/comment"
>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<input
    name="visitor_name"
    placeholder="اسمك"
    maxlength="80"
    autocomplete="name"
    required
>

<textarea
    name="comment_text"
    rows="4"
    maxlength="800"
    placeholder="تعليقك"
    required
></textarea>

<button type="submit">
إرسال
</button>

</form>


{% for item in comments %}

<div class="comment">

<b>{{ item.visitor_name }}</b>

<span class="muted">
{{ item.created_at }}
</span>

<p>
{{ item.comment_text }}
</p>

</div>

{% endfor %}

</section>

</main>


<footer>
© adimanx AI
</footer>


</body>

</html>
"""


# =========================================================
# LOGIN PAGE
# =========================================================

LOGIN = """
<!doctype html>

<html lang="ar" dir="rtl">

<head>

<meta charset="utf-8">

<meta
    name="viewport"
    content="width=device-width,initial-scale=1"
>

<title>تسجيل الدخول</title>

<style>
{{ css|safe }}

body {
    display: grid;
    place-items: center;
}

.panel {
    width: min(
        420px,
        calc(100% - 28px)
    );

    padding: 22px;
}
</style>

</head>

<body>

<form
    class="panel"
    method="post"
>

<h1>لوحة adimanx</h1>


{% for category, message in
    get_flashed_messages(with_categories=true)
%}

<div class="flash">
{{ message }}
</div>

{% endfor %}


<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>


<input
    name="username"
    placeholder="المستخدم"
    maxlength="100"
    autocomplete="username"
    required
>


<input
    name="password"
    type="password"
    placeholder="كلمة المرور"
    autocomplete="current-password"
    required
>


<button type="submit">
دخول
</button>


<p>
<a href="/">
رجوع
</a>
</p>


</form>

</body>

</html>
"""


# =========================================================
# ADMIN PAGE
# =========================================================

ADMIN = """
<!doctype html>

<html lang="ar" dir="rtl">

<head>

<meta charset="utf-8">

<meta
    name="viewport"
    content="width=device-width,initial-scale=1"
>

<meta
    name="robots"
    content="noindex,nofollow,noarchive"
>

<title>لوحة التحكم</title>

<style>
{{ css|safe }}
</style>

</head>

<body>


<nav class="nav">

<div class="wrap nav-in">

<div class="logo">
لوحة التحكم
</div>

<div>

<a href="/">
المعرض
</a>

 ·

<form
    method="post"
    action="/logout"
    style="display:inline"
>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<button type="submit">
خروج
</button>

</form>

</div>

</div>

</nav>


<div class="wrap">


{% for category, message in
    get_flashed_messages(with_categories=true)
%}

<div class="flash">
{{ message }}
</div>

{% endfor %}


<form
    class="panel"
    method="post"
    action="/admin/project"
    enctype="multipart/form-data"
>

<h3>إضافة مشروع</h3>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<input
    name="title"
    placeholder="العنوان"
    maxlength="150"
    required
>

<textarea
    name="description"
    placeholder="الوصف"
    maxlength="2000"
></textarea>

<input
    name="tech_stack"
    placeholder="Python, Flask"
    maxlength="500"
>

<input
    name="github_url"
    placeholder="https://github.com/..."
    maxlength="500"
    inputmode="url"
>

<input
    name="demo_url"
    placeholder="https://..."
    maxlength="500"
    inputmode="url"
>

<input
    type="file"
    name="image"
    accept=".png,.jpg,.jpeg,.gif,.webp"
>

<button type="submit">
حفظ المشروع
</button>

</form>


<form
    class="panel"
    method="post"
    action="/admin/post"
    enctype="multipart/form-data"
>

<h3>إضافة بوست</h3>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<input
    name="title"
    placeholder="العنوان"
    maxlength="150"
    required
>

<textarea
    name="content"
    placeholder="المحتوى"
    maxlength="5000"
    required
></textarea>

<input
    type="file"
    name="image"
    accept=".png,.jpg,.jpeg,.gif,.webp"
>

<button type="submit">
نشر
</button>

</form>


<form
    class="panel"
    method="post"
    action="/admin/video"
    enctype="multipart/form-data"
>

<h3>إضافة فيديو</h3>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<input
    name="title"
    placeholder="العنوان"
    maxlength="150"
    required
>

<textarea
    name="description"
    placeholder="الوصف"
    maxlength="2000"
></textarea>

<input
    type="file"
    name="video"
    accept=".mp4,.webm,.ogg,.mov"
    required
>

<button type="submit">
رفع الفيديو
</button>

</form>


<h2>المشاريع</h2>


{% for item in projects %}

<div class="panel row">

<div>

<b>
{{ item.title }}
</b>

<div class="muted">
{{ item.description or '' }}
</div>

</div>


<form
    method="post"
    action="/admin/delete/project/{{ item.id }}"
>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<button
    class="danger"
    type="submit"
>
حذف
</button>

</form>

</div>


{% else %}

<div class="empty">
لا توجد مشاريع.
</div>

{% endfor %}


<h2>البوستات</h2>


{% for item in posts %}

<div class="panel row">

<div>
<b>
{{ item.title }}
</b>
</div>


<form
    method="post"
    action="/admin/delete/post/{{ item.id }}"
>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<button
    class="danger"
    type="submit"
>
حذف
</button>

</form>

</div>


{% else %}

<div class="empty">
لا توجد بوستات.
</div>

{% endfor %}


<h2>الفيديوهات</h2>


{% for item in videos %}

<div class="panel row">

<div>
<b>
{{ item.title }}
</b>
</div>


<form
    method="post"
    action="/admin/delete/video/{{ item.id }}"
>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<button
    class="danger"
    type="submit"
>
حذف
</button>

</form>

</div>


{% else %}

<div class="empty">
لا توجد فيديوهات.
</div>

{% endfor %}


<h2>التعليقات</h2>


{% for item in comments %}

<div class="panel row">

<div>

<b>
{{ item.visitor_name }}
</b>

<div class="muted">
{{ item.comment_text }}
</div>

</div>


<form
    method="post"
    action="/admin/delete/comment/{{ item.id }}"
>

<input
    type="hidden"
    name="csrf_token"
    value="{{ csrf_token }}"
>

<button
    class="danger"
    type="submit"
>
حذف
</button>

</form>

</div>


{% else %}

<div class="empty">
لا توجد تعليقات.
</div>

{% endfor %}


</div>

</body>

</html>
"""


# =========================================================
# ROUTES
# =========================================================

@app.route("/")
def index():

    return render_template_string(
        INDEX,
        css=CSS,
        projects=all_rows("projects"),
        posts=all_rows("posts"),
        videos=all_rows("videos"),
        comments=all_rows("comments"),
    )


# =========================================================
# COMMENTS
# =========================================================

@app.route(
    "/comment",
    methods=["POST"],
)
def comment():

    verify_csrf()

    ip = client_ip()

    if comment_is_rate_limited(ip):

        flash(
            "انتظر قليلاً قبل إرسال تعليق آخر.",
            "error",
        )

        return redirect(
            "/#comments"
        )


    name = clean_text(
        request.form.get(
            "visitor_name"
        ),
        80,
    )

    text = clean_text(
        request.form.get(
            "comment_text"
        ),
        800,
    )


    if (
        len(name) < 2
        or len(text) < 3
    ):

        flash(
            "اكتب اسماً وتعليقاً أوضح.",
            "error",
        )

        return redirect(
            "/#comments"
        )


    con = db()

    try:

        con.execute(
            """
            INSERT INTO comments (
                visitor_name,
                comment_text,
                created_at
            )
            VALUES (?, ?, ?)
            """,
            (
                name,
                text,
                now(),
            ),
        )

        con.commit()

    finally:
        con.close()


    record_comment(ip)

    flash(
        "تم نشر تعليقك.",
        "ok",
    )

    return redirect(
        "/#comments"
    )


# =========================================================
# LOGIN
# =========================================================

@app.route(
    "/login",
    methods=["GET", "POST"],
)
def login():

    if session.get("admin"):
        return redirect(
            "/admin"
        )


    ip = client_ip()


    if request.method == "POST":

        verify_csrf()


        if login_is_blocked(ip):

            # Same generic response as a failed login.
            flash(
                "بيانات الدخول غير صحيحة.",
                "error",
            )

            return render_template_string(
                LOGIN,
                css=CSS,
            )


        username = clean_text(
            request.form.get(
                "username"
            ),
            100,
        )

        password = (
            request.form.get(
                "password"
            )
            or ""
        )


        valid_user = secrets.compare_digest(
            username,
            ADMIN_USER,
        )


        valid_password = False

        try:

            # Always perform password-hash verification
            # even if username is wrong.
            valid_password = check_password_hash(
                ADMIN_PASSWORD_HASH,
                password,
            )

        except Exception:

            valid_password = False


        if valid_user and valid_password:

            clear_login_failures(ip)

            session.clear()

            session.permanent = True

            session["admin"] = True

            session["csrf_token"] = (
                secrets.token_urlsafe(32)
            )

            return redirect(
                "/admin"
            )


        record_login_failure(ip)

        flash(
            "بيانات الدخول غير صحيحة.",
            "error",
        )


    return render_template_string(
        LOGIN,
        css=CSS,
    )


# =========================================================
# LOGOUT
# =========================================================

@app.route(
    "/logout",
    methods=["POST"],
)
def logout():

    verify_csrf()

    session.clear()

    return redirect("/")


# =========================================================
# ADMIN
# =========================================================

@app.route("/admin")
@admin_required
def admin():

    return render_template_string(
        ADMIN,
        css=CSS,
        projects=all_rows("projects"),
        posts=all_rows("posts"),
        videos=all_rows("videos"),
        comments=all_rows("comments"),
    )


# =========================================================
# ADD PROJECT
# =========================================================

@app.route(
    "/admin/project",
    methods=["POST"],
)
@admin_required
def add_project():

    verify_csrf()


    title = clean_text(
        request.form.get("title"),
        150,
    )


    description = clean_text(
        request.form.get("description"),
        2000,
    )


    tech_stack = clean_text(
        request.form.get("tech_stack"),
        500,
    )


    raw_github = request.form.get(
        "github_url"
    )


    raw_demo = request.form.get(
        "demo_url"
    )


    github_url = valid_url(
        raw_github
    )


    demo_url = valid_url(
        raw_demo
    )


    if not title:

        flash(
            "العنوان مطلوب.",
            "error",
        )

        return redirect(
            "/admin"
        )


    if raw_github and not github_url:

        flash(
            "رابط GitHub غير صالح.",
            "error",
        )

        return redirect(
            "/admin"
        )


    if raw_demo and not demo_url:

        flash(
            "رابط التجربة غير صالح.",
            "error",
        )

        return redirect(
            "/admin"
        )


    image = request.files.get(
        "image"
    )


    image_path = None


    if image and image.filename:

        image_path = save_file(
            image,
            IMAGE_EXTENSIONS,
            MAX_IMAGE_SIZE,
        )


        if not image_path:

            flash(
                "الصورة غير صالحة أو حجمها كبير.",
                "error",
            )

            return redirect(
                "/admin"
            )


    con = db()

    try:

        con.execute(
            """
            INSERT INTO projects (
                title,
                description,
                tech_stack,
                image_path,
                github_url,
                demo_url,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                title,
                description,
                tech_stack,
                image_path,
                github_url,
                demo_url,
                now(),
            ),
        )

        con.commit()

    except Exception:

        if image_path:
            remove_file(image_path)

        raise

    finally:
        con.close()


    flash(
        "تم حفظ المشروع.",
        "ok",
    )

    return redirect(
        "/admin"
    )


# =========================================================
# ADD POST
# =========================================================

@app.route(
    "/admin/post",
    methods=["POST"],
)
@admin_required
def add_post():

    verify_csrf()


    title = clean_text(
        request.form.get("title"),
        150,
    )


    content = clean_text(
        request.form.get("content"),
        5000,
    )


    if not title or not content:

        flash(
            "العنوان والمحتوى مطلوبان.",
            "error",
        )

        return redirect(
            "/admin"
        )


    image = request.files.get(
        "image"
    )


    image_path = None


    if image and image.filename:

        image_path = save_file(
            image,
            IMAGE_EXTENSIONS,
            MAX_IMAGE_SIZE,
        )


        if not image_path:

            flash(
                "الصورة غير صالحة أو حجمها كبير.",
                "error",
            )

            return redirect(
                "/admin"
            )


    con = db()

    try:

        con.execute(
            """
            INSERT INTO posts (
                title,
                content,
                image_path,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                title,
                content,
                image_path,
                now(),
            ),
        )

        con.commit()

    except Exception:

        if image_path:
            remove_file(image_path)

        raise

    finally:
        con.close()


    flash(
        "تم نشر البوست.",
        "ok",
    )

    return redirect(
        "/admin"
    )


# =========================================================
# ADD VIDEO
# =========================================================

@app.route(
    "/admin/video",
    methods=["POST"],
)
@admin_required
def add_video():

    verify_csrf()


    title = clean_text(
        request.form.get("title"),
        150,
    )


    description = clean_text(
        request.form.get("description"),
        2000,
    )


    if not title:

        flash(
            "عنوان الفيديو مطلوب.",
            "error",
        )

        return redirect(
            "/admin"
        )


    video = request.files.get(
        "video"
    )


    if not video or not video.filename:

        flash(
            "الفيديو مطلوب.",
            "error",
        )

        return redirect(
            "/admin"
        )


    video_path = save_file(
        video,
        VIDEO_EXTENSIONS,
        MAX_VIDEO_SIZE,
    )


    if not video_path:

        flash(
            "الفيديو غير صالح أو حجمه كبير.",
            "error",
        )

        return redirect(
            "/admin"
        )


    con = db()

    try:

        con.execute(
            """
            INSERT INTO videos (
                title,
                description,
                video_path,
                created_at
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                title,
                description,
                video_path,
                now(),
            ),
        )

        con.commit()

    except Exception:

        remove_file(video_path)

        raise

    finally:
        con.close()


    flash(
        "تم رفع الفيديو.",
        "ok",
    )

    return redirect(
        "/admin"
    )


# =========================================================
# DELETE
# =========================================================

@app.route(
    "/admin/delete/<kind>/<int:item_id>",
    methods=["POST"],
)
@admin_required
def delete_item(
    kind,
    item_id,
):

    verify_csrf()


    table = {
        "project": "projects",
        "post": "posts",
        "video": "videos",
        "comment": "comments",
    }.get(kind)


    if not table:
        abort(404)


    con = db()


    try:

        row = con.execute(
            f"""
            SELECT *
            FROM {table}
            WHERE id = ?
            """,
            (item_id,),
        ).fetchone()


        if not row:

            flash(
                "العنصر غير موجود.",
                "error",
            )

            return redirect(
                "/admin"
            )


        for key in (
            "image_path",
            "video_path",
        ):

            if key in row.keys():

                remove_file(
                    row[key]
                )


        con.execute(
            f"""
            DELETE FROM {table}
            WHERE id = ?
            """,
            (item_id,),
        )


        con.commit()


    finally:
        con.close()


    flash(
        "تم الحذف.",
        "ok",
    )

    return redirect(
        "/admin"
    )


# =========================================================
# FILE SERVING
# =========================================================

@app.route(
    "/file/<name>"
)
def file(name):

    safe_name = secure_filename(
        name
    )


    if not safe_name:
        abort(404)


    # Only UUID-generated upload names are accepted.
    #
    # Expected:
    # 32 hexadecimal characters + extension
    #

    if not re.fullmatch(
        r"[a-f0-9]{32}\.(png|jpg|jpeg|gif|webp|mp4|webm|ogg|mov)",
        safe_name,
        re.IGNORECASE,
    ):
        abort(404)


    return send_from_directory(
        UPLOADS,
        safe_name,
        as_attachment=False,
        max_age=3600,
    )


# =========================================================
# ERROR HANDLERS
# =========================================================

@app.errorhandler(400)
def bad_request(error):

    return (
        "Bad Request",
        400,
    )


@app.errorhandler(404)
def not_found(error):

    return (
        "Not Found",
        404,
    )


@app.errorhandler(413)
def too_large(error):

    return (
        "File too large",
        413,
    )


@app.errorhandler(405)
def method_not_allowed(error):

    return (
        "Method Not Allowed",
        405,
    )


# =========================================================
# RUN
# =========================================================

if __name__ == "__main__":

    init_db()


    port = int(
        os.environ.get(
            "PORT",
            "5000",
        )
    )


    app.run(
        host="0.0.0.0",
        port=port,
        debug=False,
    )
