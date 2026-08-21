import os
import sqlite3
import uuid
from datetime import datetime
from functools import wraps

from flask import Flask, flash, redirect, render_template_string, request, send_from_directory, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "adimanx.db")
UPLOADS = os.path.join(BASE, "uploads")
os.makedirs(UPLOADS, exist_ok=True)

app = Flask(__name__)
app.secret_key = "adimanx-change-this"
app.config["MAX_CONTENT_LENGTH"] = 80 * 1024 * 1024

ADMIN_USER = "adimanx"
ADMIN_PASS_HASH = generate_password_hash("adimanx123")
IMAGES = {"png", "jpg", "jpeg", "gif", "webp"}
VIDEOS = {"mp4", "webm", "ogg", "mov"}


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = db()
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
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            image_path TEXT,
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS videos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT,
            video_path TEXT NOT NULL,
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            visitor_name TEXT NOT NULL,
            comment_text TEXT NOT NULL,
            created_at TEXT
        );
        """
    )
    con.commit()
    con.close()


def now():
    return datetime.now().strftime("%Y/%m/%d %H:%M")

init_db()

def all_rows(table):
    con = db()
    rows = con.execute(f"SELECT * FROM {table} ORDER BY id DESC").fetchall()
    con.close()
    return rows


def save_file(fs, kinds):
    if not fs or not fs.filename or "." not in fs.filename:
        return None
    ext = fs.filename.rsplit(".", 1)[1].lower()
    if ext not in kinds:
        return None
    name = uuid.uuid4().hex + "." + ext
    fs.save(os.path.join(UPLOADS, name))
    return name


def remove_file(name):
    if not name:
        return
    path = os.path.join(UPLOADS, name)
    if os.path.isfile(path):
        os.remove(path)


def admin_required(fn):
    @wraps(fn)
    def wrap(*a, **k):
        if not session.get("admin"):
            return redirect(url_for("login"))
        return fn(*a, **k)

    return wrap


CSS = """
:root{--bg:#07061a;--card:rgba(22,16,48,.78);--line:rgba(140,110,255,.28);--blue:#4ea2ff;--purple:#9b6bff;--text:#eef2ff;--muted:#b7b4d6}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:Cairo,Tahoma,sans-serif;background:radial-gradient(800px 400px at 10% -10%,rgba(78,162,255,.22),transparent 50%),radial-gradient(700px 400px at 100% 0,rgba(155,107,255,.28),transparent 45%),#07061a;color:var(--text);min-height:100vh}
.wrap{width:min(1100px,calc(100% - 28px));margin:auto}
.nav{position:sticky;top:0;background:rgba(7,6,26,.75);border-bottom:1px solid var(--line);backdrop-filter:blur(12px)}
.nav-in{display:flex;justify-content:space-between;align-items:center;padding:12px 0}
.logo{font-weight:800;background:linear-gradient(90deg,var(--blue),var(--purple));-webkit-background-clip:text;background-clip:text;color:transparent}
a{color:#9ec8ff;text-decoration:none}
.hero{padding:56px 0 28px}
h1{font-size:clamp(28px,7vw,56px)}
h1 span{background:linear-gradient(90deg,var(--blue),var(--purple));-webkit-background-clip:text;background-clip:text;color:transparent}
.lead{color:var(--muted);margin:10px 0 16px}
.stats{display:flex;gap:10px;flex-wrap:wrap}
.stat,.card,.panel{background:var(--card);border:1px solid var(--line);border-radius:16px}
.stat{padding:12px 14px;min-width:110px}
.stat b{display:block;font-size:22px}
section{padding:26px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:12px}
.card img,.card video{width:100%;height:170px;object-fit:cover;background:#140b2e;display:block;border-radius:16px 16px 0 0}
.card .b{padding:12px}
.muted{color:var(--muted)}
.empty{border:1px dashed var(--line);border-radius:16px;padding:22px;text-align:center;color:var(--muted)}
input,textarea{width:100%;background:#0c0a22;color:#fff;border:1px solid var(--line);border-radius:10px;padding:10px;margin:6px 0 10px;font-family:inherit}
button{border:0;border-radius:10px;padding:10px 14px;font-weight:800;color:#fff;background:linear-gradient(90deg,#3b82f6,#7c3aed);font-family:inherit}
.danger{background:#8b1e3f}
.flash{margin:8px 0;padding:10px;border-radius:10px;background:rgba(78,162,255,.15)}
.comment{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px;margin-top:10px}
footer{text-align:center;color:var(--muted);padding:24px}
.row{display:flex;justify-content:space-between;gap:8px;align-items:start}
"""

INDEX = """
<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>adimanx AI</title>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;700;800&display=swap" rel="stylesheet">
<style>""" + CSS + """</style></head><body>
<nav class="nav"><div class="wrap nav-in"><div class="logo">adimanx AI</div>
<div><a href="#projects">المشاريع</a> · <a href="#posts">البوستات</a> · <a href="#videos">الفيديوهات</a> · <a href="#comments">تعليق</a> · <a href="/login">أدمن</a></div></div></nav>
<header class="wrap hero">
<h1>مرحباً، أنا <span>adimanx AI</span></h1>
<p class="lead">فتى أتعلم بايثون وأهتم بالذكاء الاصطناعي، وأبني أنظمة AI Agents.</p>
<div class="stats">
<div class="stat"><b>{{projects|length}}</b><span class="muted">مشروع</span></div>
<div class="stat"><b>{{posts|length}}</b><span class="muted">بوست</span></div>
<div class="stat"><b>{{videos|length}}</b><span class="muted">فيديو</span></div>
<div class="stat"><b>{{comments|length}}</b><span class="muted">تعليق</span></div>
</div></header>
<main class="wrap">
<section id="projects"><h2>المشاريع</h2>
{% if projects %}<div class="grid">{% for i in projects %}<article class="card">
{% if i.image_path %}<img src="/file/{{i.image_path}}">{% endif %}
<div class="b"><h3>{{i.title}}</h3><p class="muted">{{i.description or ''}}</p>
{% if i.github_url %}<a href="{{i.github_url}}">GitHub</a>{% endif %}
{% if i.demo_url %} · <a href="{{i.demo_url}}">تجربة</a>{% endif %}
</div></article>{% endfor %}</div>
{% else %}<div class="empty">لا توجد مشاريع بعد.</div>{% endif %}
</section>
<section id="posts"><h2>البوستات</h2>
{% if posts %}<div class="grid">{% for i in posts %}<article class="card">
{% if i.image_path %}<img src="/file/{{i.image_path}}">{% endif %}
<div class="b"><h3>{{i.title}}</h3><p class="muted">{{i.content}}</p></div></article>{% endfor %}</div>
{% else %}<div class="empty">لا توجد بوستات بعد.</div>{% endif %}
</section>
<section id="videos"><h2>الفيديوهات</h2>
{% if videos %}<div class="grid">{% for i in videos %}<article class="card">
<video controls src="/file/{{i.video_path}}"></video>
<div class="b"><h3>{{i.title}}</h3><p class="muted">{{i.description or ''}}</p></div></article>{% endfor %}</div>
{% else %}<div class="empty">لا توجد فيديوهات بعد.</div>{% endif %}
</section>
<section id="comments"><h2>تعليقات الزوار</h2>
{% for c,m in get_flashed_messages(with_categories=true) %}<div class="flash">{{m}}</div>{% endfor %}
<form method="post" action="/comment">
<input name="visitor_name" placeholder="اسمك" required>
<textarea name="comment_text" rows="4" placeholder="تعليقك" required></textarea>
<button>إرسال</button>
</form>
{% for i in comments %}<div class="comment"><b>{{i.visitor_name}}</b> <span class="muted">{{i.created_at}}</span><p>{{i.comment_text}}</p></div>{% endfor %}
</section>
</main>
<footer>© adimanx AI</footer>
</body></html>
"""

LOGIN = """
<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>دخول</title>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;700;800&display=swap" rel="stylesheet">
<style>""" + CSS + """ body{display:grid;place-items:center}.panel{width:min(420px,calc(100% - 28px));padding:22px}</style></head>
<body><form class="panel" method="post">
<h1>لوحة adimanx</h1>
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
<input name="username" placeholder="المستخدم" required>
<input name="password" type="password" placeholder="كلمة المرور" required>
<button>دخول</button>
<p><a href="/">رجوع</a></p>
</form></body></html>
"""

ADMIN = """
<!doctype html><html lang="ar" dir="rtl"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>أدمن</title>
<link href="https://fonts.googleapis.com/css2?family=Cairo:wght@400;700;800&display=swap" rel="stylesheet">
<style>""" + CSS + """ .panel{padding:16px;margin:12px 0}</style></head>
<body>
<nav class="nav"><div class="wrap nav-in"><div class="logo">لوحة التحكم</div><div><a href="/">المعرض</a> · <a href="/logout">خروج</a></div></div></nav>
<div class="wrap">
{% for m in get_flashed_messages() %}<div class="flash">{{m}}</div>{% endfor %}
<form class="panel" method="post" action="/admin/project" enctype="multipart/form-data">
<h3>مشروع</h3>
<input name="title" placeholder="العنوان" required>
<textarea name="description" placeholder="الوصف"></textarea>
<input name="tech_stack" placeholder="Python, Flask">
<input name="github_url" placeholder="GitHub">
<input name="demo_url" placeholder="رابط التجربة">
<input type="file" name="image" accept="image/*">
<button>حفظ المشروع</button>
</form>
<form class="panel" method="post" action="/admin/post" enctype="multipart/form-data">
<h3>بوست</h3>
<input name="title" placeholder="العنوان" required>
<textarea name="content" placeholder="المحتوى" required></textarea>
<input type="file" name="image" accept="image/*">
<button>نشر</button>
</form>
<form class="panel" method="post" action="/admin/video" enctype="multipart/form-data">
<h3>فيديو</h3>
<input name="title" placeholder="العنوان" required>
<textarea name="description" placeholder="الوصف"></textarea>
<input type="file" name="video" accept="video/*" required>
<button>رفع</button>
</form>
<h2>المشاريع</h2>
{% for i in projects %}<div class="panel row"><div><b>{{i.title}}</b><div class="muted">{{i.description}}</div></div>
<form method="post" action="/admin/delete/project/{{i.id}}"><button class="danger">حذف</button></form></div>{% endfor %}
<h2>البوستات</h2>
{% for i in posts %}<div class="panel row"><div><b>{{i.title}}</b></div>
<form method="post" action="/admin/delete/post/{{i.id}}"><button class="danger">حذف</button></form></div>{% endfor %}
<h2>الفيديوهات</h2>
{% for i in videos %}<div class="panel row"><div><b>{{i.title}}</b></div>
<form method="post" action="/admin/delete/video/{{i.id}}"><button class="danger">حذف</button></form></div>{% endfor %}
<h2>التعليقات</h2>
{% for i in comments %}<div class="panel row"><div><b>{{i.visitor_name}}</b><div class="muted">{{i.comment_text}}</div></div>
<form method="post" action="/admin/delete/comment/{{i.id}}"><button class="danger">حذف</button></form></div>{% endfor %}
</div></body></html>
"""


@app.route("/")
def index():
    return render_template_string(
        INDEX,
        projects=all_rows("projects"),
        posts=all_rows("posts"),
        videos=all_rows("videos"),
        comments=all_rows("comments"),
    )


@app.route("/comment", methods=["POST"])
def comment():
    name = (request.form.get("visitor_name") or "").strip()
    text = (request.form.get("comment_text") or "").strip()
    if len(name) < 2 or len(text) < 3:
        flash("اكتب اسماً وتعليقاً أوضح.", "e")
        return redirect("/#comments")
    con = db()
    con.execute(
        "INSERT INTO comments(visitor_name,comment_text,created_at) VALUES(?,?,?)",
        (name[:80], text[:800], now()),
    )
    con.commit()
    con.close()
    flash("تم نشر تعليقك.", "ok")
    return redirect("/#comments")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("admin"):
        return redirect("/admin")
    if request.method == "POST":
        u = (request.form.get("username") or "").strip()
        p = request.form.get("password") or ""
        if u == ADMIN_USER and check_password_hash(ADMIN_PASS_HASH, p):
            session["admin"] = True
            return redirect("/admin")
        flash("بيانات الدخول غلط.")
    return render_template_string(LOGIN)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/admin")
@admin_required
def admin():
    return render_template_string(
        ADMIN,
        projects=all_rows("projects"),
        posts=all_rows("posts"),
        videos=all_rows("videos"),
        comments=all_rows("comments"),
    )


@app.route("/admin/project", methods=["POST"])
@admin_required
def add_project():
    title = (request.form.get("title") or "").strip()
    if not title:
        flash("العنوان مطلوب.")
        return redirect("/admin")
    img = save_file(request.files.get("image"), IMAGES)
    con = db()
    con.execute(
        "INSERT INTO projects(title,description,tech_stack,image_path,github_url,demo_url,created_at) VALUES(?,?,?,?,?,?,?)",
        (
            title,
            request.form.get("description", "").strip(),
            request.form.get("tech_stack", "").strip(),
            img,
            request.form.get("github_url", "").strip(),
            request.form.get("demo_url", "").strip(),
            now(),
        ),
    )
    con.commit()
    con.close()
    flash("تم حفظ المشروع.")
    return redirect("/admin")


@app.route("/admin/post", methods=["POST"])
@admin_required
def add_post():
    title = (request.form.get("title") or "").strip()
    content = (request.form.get("content") or "").strip()
    if not title or not content:
        flash("العنوان والمحتوى مطلوبان.")
        return redirect("/admin")
    img = save_file(request.files.get("image"), IMAGES)
    con = db()
    con.execute(
        "INSERT INTO posts(title,content,image_path,created_at) VALUES(?,?,?,?)",
        (title, content, img, now()),
    )
    con.commit()
    con.close()
    flash("تم نشر البوست.")
    return redirect("/admin")


@app.route("/admin/video", methods=["POST"])
@admin_required
def add_video():
    title = (request.form.get("title") or "").strip()
    path = save_file(request.files.get("video"), VIDEOS)
    if not title or not path:
        flash("ارفع فيديو mp4 أو webm.")
        return redirect("/admin")
    con = db()
    con.execute(
        "INSERT INTO videos(title,description,video_path,created_at) VALUES(?,?,?,?)",
        (title, request.form.get("description", "").strip(), path, now()),
    )
    con.commit()
    con.close()
    flash("تم رفع الفيديو.")
    return redirect("/admin")


@app.route("/admin/delete/<kind>/<int:item_id>", methods=["POST"])
@admin_required
def delete_item(kind, item_id):
    table = {"project": "projects", "post": "posts", "video": "videos", "comment": "comments"}.get(kind)
    if not table:
        return redirect("/admin")
    con = db()
    row = con.execute(f"SELECT * FROM {table} WHERE id=?", (item_id,)).fetchone()
    if row:
        for key in ("image_path", "video_path"):
            if key in row.keys():
                remove_file(row[key])
        con.execute(f"DELETE FROM {table} WHERE id=?", (item_id,))
        con.commit()
    con.close()
    flash("تم الحذف.")
    return redirect("/admin")


@app.route("/file/<name>")
def file(name):
    name = secure_filename(name)
    return send_from_directory(UPLOADS, name)


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)
