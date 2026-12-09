import os, secrets
from flask import Flask, request, session, redirect, abort, render_template_string, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
import psycopg
app=Flask(__name__)
app.secret_key=os.environ["SECRET_KEY"]
app.config.update(SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE="Lax",MAX_CONTENT_LENGTH=1024*1024)
def db(): return psycopg.connect(os.environ["DATABASE_URL"])
with db() as c:
 c.execute("CREATE TABLE IF NOT EXISTS accounts (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, username text UNIQUE NOT NULL, password_hash text NOT NULL, admin boolean DEFAULT false, created_at timestamptz DEFAULT now())")
 c.execute("CREATE TABLE IF NOT EXISTS activity (id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, user_id bigint REFERENCES accounts(id), event text NOT NULL, at timestamptz DEFAULT now())")
def csrf():
 if "csrf" not in session: session["csrf"]=secrets.token_hex(32)
 return session["csrf"]
@app.before_request
def guard():
 if request.method=="POST" and not secrets.compare_digest(request.form.get("csrf",""),session.get("csrf","!")): abort(403)
def page(title,body,**kw):
 return render_template_string('<meta charset="utf-8"><meta name="viewport" content="width=device-width"><style>body{font:18px Arial;background:#f7f8f7;color:#1d3c32;max-width:700px;margin:40px auto;padding:20px}input,button{display:block;padding:12px;margin:12px 0;border-radius:8px;font:inherit;max-width:95%}button{background:#1d3c32;color:white}a{color:#305848}table{width:100%}td{padding:8px}</style><h1>SaveWise – {{title}}</h1>'+body,title=title,csrf=csrf(),**kw)
@app.route("/")
def home():
 with db() as c: c.execute("INSERT INTO activity(user_id,event) VALUES (%s,'visit')",(session.get("uid"),))
 return redirect("/dashboard" if session.get("uid") else "/login")
@app.route("/login",methods=["GET","POST"])
def login():
 if request.method=="POST":
  with db() as c:
   u=c.execute("SELECT id,password_hash,admin FROM accounts WHERE username=%s",(request.form.get("username","").lower(),)).fetchone()
   if u and check_password_hash(u[1],request.form.get("password","")):
    session.clear();session.update(uid=u[0],admin=u[2]);c.execute("INSERT INTO activity(user_id,event) VALUES (%s,'login')",(u[0],));return redirect("/dashboard")
  return page("כניסה","<p>פרטי התחברות שגויים</p><a href='/login'>נסי שוב</a>"),401
 return page("כניסה",'<form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input name="username" placeholder="שם משתמש" required><input name="password" type="password" placeholder="סיסמה" required><button>כניסה</button></form><a href="/register">הרשמה</a><p>נרשמות כניסות ופעולות לצורכי ניהול. אין להזין מידע פיננסי אמיתי.</p>')
@app.route("/register",methods=["GET","POST"])
def register():
 if request.method=="POST":
  name=request.form.get("username","").strip().lower();pw=request.form.get("password","")
  if not 3<=len(name)<=80 or not 12<=len(pw)<=256 or name=="hodi": abort(400)
  with db() as c:
   u=c.execute("INSERT INTO accounts(username,password_hash) VALUES (%s,%s) ON CONFLICT DO NOTHING RETURNING id",(name,generate_password_hash(pw))).fetchone()
   if not u: return "Username unavailable",409
   c.execute("INSERT INTO activity(user_id,event) VALUES (%s,'register')",(u[0],))
  return redirect("/login")
 return page("הרשמה",'<form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input name="username" required placeholder="שם משתמש"><input name="password" type="password" minlength="12" required placeholder="סיסמה"><p>פעילות התחברות נרשמת לצורכי ניהול.</p><button>הרשמה</button></form>')
@app.route("/dashboard")
def dashboard():
 if not session.get("uid"): return redirect("/login")
 return send_from_directory("public","index.html")
@app.route("/admin")
def admin():
 if not session.get("admin"): abort(403)
 with db() as c:
  users=c.execute("SELECT username,created_at FROM accounts ORDER BY created_at DESC").fetchall()
  events=c.execute("SELECT COALESCE(a.username,'anonymous'),b.event,b.at FROM activity b LEFT JOIN accounts a ON a.id=b.user_id ORDER BY b.at DESC LIMIT 100").fetchall()
 return page("ניהול",'<a href="/dashboard">דשבורד</a><h2>משתמשים: {{users|length}}</h2>{% for u in users %}<p>{{u[0]}} – {{u[1]}}</p>{% endfor %}<h2>פעילות אחרונה</h2>{% for e in events %}<p>{{e[0]}} – {{e[1]}} – {{e[2]}}</p>{% endfor %}',users=users,events=events)
@app.route("/healthz")
def health(): return "ok"
