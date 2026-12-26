#!/usr/bin/env python3
"""RESPECT APP shared backend. Python standard library only."""
import os, json, sqlite3, secrets, hashlib, hmac, time, mimetypes, re
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, unquote, parse_qs
from http.cookies import SimpleCookie
from pathlib import Path

ROOT=Path(__file__).resolve().parent
# Load private deployment settings from an optional local .env file.
_env=ROOT/'.env'
if _env.exists():
 for _line in _env.read_text(encoding='utf-8').splitlines():
  _line=_line.strip()
  if _line and not _line.startswith('#') and '=' in _line:
   _k,_v=_line.split('=',1); os.environ.setdefault(_k.strip(),_v.strip().strip('\"').strip("'"))
DB=Path(os.environ.get('RESPECT_DB', ROOT/'respect.sqlite3'))
HOST=os.environ.get('HOST','0.0.0.0'); PORT=int(os.environ.get('PORT','8080'))
OWNER_EMAIL=os.environ.get('OWNER_EMAIL','').strip().lower()
OWNER_PASSWORD=os.environ.get('OWNER_PASSWORD','')
OWNER_CODE=os.environ.get('OWNER_CODE','').strip()
SESSION_SECONDS=60*60*24*30

def db():
 DB.parent.mkdir(parents=True, exist_ok=True)
 c=sqlite3.connect(DB, timeout=20); c.row_factory=sqlite3.Row
 c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA journal_mode=WAL'); return c

def pw_hash(pw, salt=None):
 salt=salt or secrets.token_bytes(16); return salt.hex()+':'+hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,310000).hex()
def pw_ok(pw, stored):
 try:
  s,h=stored.split(':'); return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256',pw.encode(),bytes.fromhex(s),310000).hex(),h)
 except Exception:return False

def init():
 c=db(); c.executescript('''
 CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE NOT NULL, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL, avatar TEXT DEFAULT '', bio TEXT DEFAULT '', banner TEXT DEFAULT '', password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user', can_news INTEGER NOT NULL DEFAULT 0, can_suggestions INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1, verified INTEGER NOT NULL DEFAULT 0, follower_bonus INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL,owner_unlocked INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS follows(follower_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,following_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created INTEGER NOT NULL,PRIMARY KEY(follower_id,following_id),CHECK(follower_id<>following_id));
 CREATE TABLE IF NOT EXISTS posts(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL REFERENCES users(id),text TEXT NOT NULL,image TEXT DEFAULT '',created INTEGER NOT NULL,legacy_key TEXT UNIQUE);
 CREATE TABLE IF NOT EXISTS likes(post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created INTEGER NOT NULL,PRIMARY KEY(post_id,user_id));
 CREATE TABLE IF NOT EXISTS reposts(post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created INTEGER NOT NULL,PRIMARY KEY(post_id,user_id));
 CREATE TABLE IF NOT EXISTS post_views(post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created INTEGER NOT NULL,PRIMARY KEY(post_id,user_id));
 CREATE TABLE IF NOT EXISTS replies(id INTEGER PRIMARY KEY AUTOINCREMENT,post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id),text TEXT NOT NULL,created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS news(id INTEGER PRIMARY KEY AUTOINCREMENT,title TEXT NOT NULL,body TEXT NOT NULL,author_id INTEGER NOT NULL REFERENCES users(id),created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS suggestions(id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL REFERENCES users(id),body TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'new',created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS post_hides(post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created INTEGER NOT NULL,PRIMARY KEY(post_id,user_id));
 CREATE TABLE IF NOT EXISTS user_blocks(blocker_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,blocked_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,created INTEGER NOT NULL,PRIMARY KEY(blocker_id,blocked_id));
 CREATE TABLE IF NOT EXISTS post_reports(id INTEGER PRIMARY KEY AUTOINCREMENT,post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,reporter_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,reason TEXT NOT NULL,details TEXT DEFAULT '',status TEXT NOT NULL DEFAULT 'new',created INTEGER NOT NULL,UNIQUE(post_id,reporter_id));
 ''')
 session_cols={r[1] for r in c.execute('PRAGMA table_info(sessions)').fetchall()}
 if 'owner_unlocked' not in session_cols:c.execute('ALTER TABLE sessions ADD COLUMN owner_unlocked INTEGER NOT NULL DEFAULT 0')
 user_cols={r[1] for r in c.execute('PRAGMA table_info(users)').fetchall()}
 if 'bio' not in user_cols:c.execute("ALTER TABLE users ADD COLUMN bio TEXT DEFAULT ''")
 if 'banner' not in user_cols:c.execute("ALTER TABLE users ADD COLUMN banner TEXT DEFAULT ''")
 if 'verified' not in user_cols:c.execute("ALTER TABLE users ADD COLUMN verified INTEGER NOT NULL DEFAULT 0")
 if 'follower_bonus' not in user_cols:c.execute("ALTER TABLE users ADD COLUMN follower_bonus INTEGER NOT NULL DEFAULT 0")
 if 'follower_display' not in user_cols:c.execute("ALTER TABLE users ADD COLUMN follower_display INTEGER DEFAULT NULL")
 cols={r[1] for r in c.execute('PRAGMA table_info(posts)').fetchall()}
 if 'legacy_key' not in cols:c.execute('ALTER TABLE posts ADD COLUMN legacy_key TEXT')
 c.execute('CREATE UNIQUE INDEX IF NOT EXISTS posts_legacy_key_unique ON posts(legacy_key) WHERE legacy_key IS NOT NULL')
 c.execute("INSERT OR IGNORE INTO settings(key,value) VALUES('maintenance','0')")
 if OWNER_EMAIL and OWNER_PASSWORD:
  row=c.execute('SELECT id FROM users WHERE email=?',(OWNER_EMAIL,)).fetchone()
  if not row:
   c.execute('INSERT INTO users(email,username,name,password_hash,role,created) VALUES(?,?,?,?,?,?)',(OWNER_EMAIL,'owner','RESPECT OWNER',pw_hash(OWNER_PASSWORD),'owner',int(time.time()*1000)))
  else:c.execute("UPDATE users SET role='owner' WHERE email=?",(OWNER_EMAIL,))
 c.commit(); c.close()

def pub_user(r): return {'id':r['id'],'email':r['email'],'username':r['username'],'handle':r['username'],'name':r['name'],'avatar':r['avatar'],'bio':r['bio'] or '', 'banner':r['banner'] or '', 'createdAt':r['created'],'role':r['role'],'canNews':bool(r['can_news']),'canSuggestions':bool(r['can_suggestions']),'verified':bool(r['verified']),'followerBonus':r['follower_bonus'],'followerDisplay':r['follower_display']}
class H(BaseHTTPRequestHandler):
 server_version='RespectApp/1.0'
 def log_message(self,*a): pass
 def send(self,status,obj=None,headers=None):
  body=(json.dumps(obj,ensure_ascii=False).encode() if obj is not None else b'')
  self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(body))); self.send_header('Cache-Control','no-store')
  for k,v in (headers or {}).items():self.send_header(k,v)
  self.end_headers(); self.wfile.write(body)
 def body(self):
  n=int(self.headers.get('Content-Length','0')); return json.loads(self.rfile.read(min(n,8_000_000)) or b'{}')
 def get_path(self):return unquote(urlparse(self.path).path)
 def auth(self):
  ck=SimpleCookie(); ck.load(self.headers.get('Cookie','')); morsel=ck.get('respect_session')
  if not morsel:return None
  token=morsel.value; c=db(); r=c.execute('SELECT u.*,s.owner_unlocked FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>? AND u.active=1',(hashlib.sha256(token.encode()).hexdigest(),int(time.time()))).fetchone(); c.close()
  if r and r['owner_unlocked']:
   out=dict(r); out['role']='owner'; return out
  return r
 def need(self,roles=('user','admin','owner')):
  u=self.auth()
  if not u:self.send(401,{'error':'يلزم تسجيل الدخول'});return None
  if u['role'] not in roles:self.send(403,{'error':'ليس لديك صلاحية'});return None
  return u
 def do_GET(self):
  p=self.get_path(); c=db(); u=self.auth()
  if p=='/api/me':
   self.send(200,{'user':pub_user(u) if u else None}); c.close(); return
  if p=='/api/maintenance':
   v=c.execute("SELECT value FROM settings WHERE key='maintenance'").fetchone()[0]=='1'; c.close(); self.send(200,{'maintenance':v}); return
  if p=='/api/feed':
   if c.execute("SELECT value FROM settings WHERE key='maintenance'").fetchone()[0]=='1' and u and u['role']!='owner':c.close();self.send(423,{'error':'التطبيق في وضع الصيانة'});return
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   rows=c.execute('''SELECT p.*,u.name,u.username,u.avatar,u.verified,(SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) likes,(SELECT COUNT(*) FROM reposts r WHERE r.post_id=p.id) reposts,(SELECT COUNT(*) FROM replies x WHERE x.post_id=p.id) replies,(SELECT COUNT(*) FROM post_views v WHERE v.post_id=p.id) views,EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=?) liked,EXISTS(SELECT 1 FROM reposts r WHERE r.post_id=p.id AND r.user_id=?) reposted FROM posts p JOIN users u ON u.id=p.user_id
   WHERE NOT EXISTS(SELECT 1 FROM post_hides h WHERE h.post_id=p.id AND h.user_id=?)
   AND NOT EXISTS(SELECT 1 FROM user_blocks b WHERE b.blocker_id=? AND b.blocked_id=p.user_id)
   ORDER BY p.created DESC LIMIT 500''',(u['id'],u['id'],u['id'],u['id'])).fetchall()
   posts=[]
   for r in rows:
    reps=c.execute('SELECT x.id,x.text,x.created,u.name,u.username,u.avatar,u.verified FROM replies x JOIN users u ON u.id=x.user_id WHERE x.post_id=? ORDER BY x.created',(r['id'],)).fetchall()
    posts.append({'id':r['id'],'text':r['text'],'image':r['image'],'created':r['created'],'author':r['name'],'handle':r['username'],'avatar':r['avatar'],'verified':bool(r['verified']),'likes':r['likes'],'reposts':r['reposts'],'views':r['views'],'replies':[dict(id=x['id'],text=x['text'],created=x['created'],author=x['name'],handle=x['username'],avatar=x['avatar'],verified=bool(x['verified'])) for x in reps],'liked':bool(r['liked']),'reposted':bool(r['reposted'])})
   c.execute('DELETE FROM news WHERE created < ?', (int(time.time()*1000)-60*60*1000,))
   ns=c.execute('SELECT n.*,u.name author FROM news n JOIN users u ON u.id=n.author_id ORDER BY n.created DESC LIMIT 100').fetchall()
   c.close(); self.send(200,{'posts':posts,'news':[dict(id=x['id'],title=x['title'],body=x['body'],author=x['author'],created=x['created']) for x in ns]});return
  if p=='/api/search':
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   q=parse_qs(urlparse(self.path).query).get('q',[''])[0].strip()
   if not q:c.close();self.send(200,{'posts':[],'accounts':[]});return
   q=q[:80]
   rows=c.execute('''SELECT p.*,u.name,u.username,u.avatar,u.verified,
     (SELECT COUNT(*) FROM likes l WHERE l.post_id=p.id) likes,
     (SELECT COUNT(*) FROM post_views v WHERE v.post_id=p.id) views
     FROM posts p JOIN users u ON u.id=p.user_id
     WHERE instr(lower(p.text),lower(?))>0 OR instr(lower(u.name),lower(?))>0 OR instr(lower(u.username),lower(?))>0
     ORDER BY CASE WHEN lower(u.username)=lower(?) THEN 0 WHEN lower(u.username) LIKE lower(?)||'%' THEN 1 WHEN lower(u.name)=lower(?) THEN 2 WHEN lower(p.text) LIKE lower(?)||'%' THEN 3 ELSE 4 END, p.created DESC LIMIT 50''',(q,q,q,q,q,q,q)).fetchall()
   accounts=c.execute('''SELECT id,name,username,avatar,bio,verified,
     COALESCE(follower_display,(SELECT COUNT(*) FROM follows f WHERE f.following_id=users.id)+follower_bonus) followers,
     (SELECT COUNT(*) FROM follows f WHERE f.follower_id=users.id) following,
     EXISTS(SELECT 1 FROM follows f WHERE f.follower_id=? AND f.following_id=users.id) is_following
     FROM users
     WHERE instr(lower(username),lower(?))>0 OR instr(lower(name),lower(?))>0
     ORDER BY CASE WHEN lower(username)=lower(?) THEN 0 WHEN lower(username) LIKE lower(?)||'%' THEN 1 WHEN lower(name)=lower(?) THEN 2 ELSE 3 END, followers DESC, lower(username)''',(u['id'],q,q,q,q,q)).fetchall()
   posts=[{'id':r['id'],'text':r['text'],'image':r['image'],'created':r['created'],'author':r['name'],'handle':r['username'],'avatar':r['avatar'],'verified':bool(r['verified']),'likes':r['likes'],'views':r['views']} for r in rows]
   accts=[{'id':r['id'],'name':r['name'],'handle':r['username'],'avatar':r['avatar'],'bio':r['bio'] or '', 'verified':bool(r['verified']),'followers':r['followers'],'following':r['following'],'isFollowing':bool(r['is_following'])} for r in accounts]
   c.close();self.send(200,{'posts':posts,'accounts':accts});return
  if p=='/api/following':
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   rows=c.execute('SELECT u.username FROM follows f JOIN users u ON u.id=f.following_id WHERE f.follower_id=?',(u['id'],)).fetchall()
   c.close();self.send(200,{'following':[r['username'] for r in rows]});return
  if p.startswith('/api/users/'):
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   try:uid=int(p.strip('/').split('/')[2])
   except Exception:c.close();self.send(400,{'error':'الحساب غير صالح'});return
   r=c.execute('SELECT * FROM users WHERE id=? AND active=1',(uid,)).fetchone()
   if not r:c.close();self.send(404,{'error':'الحساب غير موجود'});return
   actual_followers=c.execute('SELECT COUNT(*) FROM follows WHERE following_id=?',(uid,)).fetchone()[0]
   followers=r['follower_display'] if r['follower_display'] is not None else actual_followers+r['follower_bonus']
   following=c.execute('SELECT COUNT(*) FROM follows WHERE follower_id=?',(uid,)).fetchone()[0]
   is_following=bool(c.execute('SELECT 1 FROM follows WHERE follower_id=? AND following_id=?',(u['id'],uid)).fetchone())
   c.close();self.send(200,{'user':pub_user(r),'followers':followers,'following':following,'isFollowing':is_following});return
  if p=='/api/owner/accounts':
   if not u or u['role']!='owner':c.close();self.send(403,{'error':'صلاحية الأونر مطلوبة'});return
   q=self.headers.get('X-Search','').strip(); rows=c.execute('SELECT * FROM users WHERE email LIKE ? OR username LIKE ? OR name LIKE ? ORDER BY created DESC LIMIT 200',('%'+q+'%','%'+q+'%','%'+q+'%')).fetchall(); c.close(); self.send(200,{'accounts':[pub_user(x) for x in rows]});return
  if p=='/api/owner/reports':
   if not u or u['role']!='owner':c.close();self.send(403,{'error':'صلاحية الأونر مطلوبة'});return
   rows=c.execute('''SELECT r.id,r.post_id,r.reason,r.details,r.status,r.created,
     reporter.username reporter,author.username target,p.text
     FROM post_reports r JOIN users reporter ON reporter.id=r.reporter_id
     JOIN posts p ON p.id=r.post_id JOIN users author ON author.id=p.user_id
     ORDER BY r.created DESC LIMIT 500''').fetchall()
   c.close();self.send(200,{'reports':[dict(id=x['id'],postId=x['post_id'],reason=x['reason'],details=x['details'],status=x['status'],created=x['created'],reporter=x['reporter'],target=x['target'],text=x['text']) for x in rows]});return
  if p=='/api/owner/suggestions' or p=='/api/admin/suggestions':
   if not u or not (u['role']=='owner' or (u['role']=='admin' and u['can_suggestions'])):c.close();self.send(403,{'error':'ليس لديك صلاحية الاطلاع على الاقتراحات'});return
   rows=c.execute('SELECT s.*,u.name,u.username,u.avatar FROM suggestions s JOIN users u ON u.id=s.user_id ORDER BY s.created DESC').fetchall(); c.close();self.send(200,{'suggestions':[dict(id=x['id'],body=x['body'],status=x['status'],created=x['created'],name=x['name'],username=x['username'],avatar=x['avatar']) for x in rows]});return
  if p=='/':
   c.close(); data=(ROOT/'index.html').read_bytes(); self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data);return
  rel=p.lstrip('/')
  allowed=(rel in ('manifest.json','sw.js') or rel.startswith('assets/') or rel.startswith('avatars/'))
  file=(ROOT/rel).resolve()
  if allowed and ROOT in file.parents and file.is_file():
   data=file.read_bytes();self.send_response(200);self.send_header('Content-Type',mimetypes.guess_type(str(file))[0] or 'application/octet-stream');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data);return
  c.close();self.send(404,{'error':'غير موجود'})
 def do_POST(self):
  p=self.get_path(); d=self.body(); c=db(); now=int(time.time()*1000); u=self.auth()
  def session(user):
   token=secrets.token_urlsafe(36); c.execute('INSERT INTO sessions(token_hash,user_id,expires) VALUES(?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),user['id'],int(time.time())+SESSION_SECONDS)); c.commit();return {'Set-Cookie':f'respect_session={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={SESSION_SECONDS}'+('; Secure' if self.headers.get('X-Forwarded-Proto')=='https' else '')}
  if p=='/api/auth/signup':
   if c.execute("SELECT value FROM settings WHERE key='maintenance'").fetchone()[0]=='1':c.close();self.send(423,{'error':'التسجيل متوقف أثناء الصيانة'});return
   email=str(d.get('email','')).strip().lower(); name=str(d.get('name','')).strip(); username=str(d.get('username',d.get('handle',''))).strip().lstrip('@').lower(); pw=str(d.get('password',''))
   if not email or not re.fullmatch(r'[^\s@]+@gmail\.com', email, re.I) or not name or not username or len(pw)<8 or len(username)<3 or len(username)>20 or not all(x.isalnum() or x=='_' for x in username):c.close();self.send(400,{'error':'تحقق من البيانات، وكلمة المرور 8 خانات على الأقل'});return
   if c.execute('SELECT 1 FROM users WHERE username=?',(username,)).fetchone():c.close();self.send(409,{'error':'اسم المستخدم @'+username+' مستخدم بالفعل، اختر اسماً آخر.'});return
   if c.execute('SELECT 1 FROM users WHERE email=?',(email,)).fetchone():c.close();self.send(409,{'error':'البريد الإلكتروني مستخدم بالفعل.'});return
   try:c.execute('INSERT INTO users(email,username,name,password_hash,created) VALUES(?,?,?,?,?)',(email,username,name,pw_hash(pw),now));c.commit()
   except sqlite3.IntegrityError:
    used=c.execute('SELECT 1 FROM users WHERE username=?',(username,)).fetchone()
    c.close();self.send(409,{'error':('اسم المستخدم @'+username+' مستخدم بالفعل، اختر اسماً آخر.') if used else 'البريد الإلكتروني مستخدم بالفعل.'});return
   user=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone(); headers=session(user);c.close();self.send(200,{'user':pub_user(user)},headers);return
  if p=='/api/auth/login':
   email=str(d.get('email','')).strip().lower(); r=c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
   if not re.fullmatch(r'[^\s@]+@gmail\.com', email, re.I):c.close();self.send(400,{'error':'استخدم بريداً ينتهي بـ @gmail.com'});return
   if not r or not r['active'] or not pw_ok(str(d.get('password','')),r['password_hash']):c.close();self.send(401,{'error':'البريد أو كلمة المرور غير صحيحة'});return
   headers=session(r);c.close();self.send(200,{'user':pub_user(r)},headers);return
  if p.startswith('/api/follow/'):
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   try:uid=int(p.strip('/').split('/')[2])
   except Exception:c.close();self.send(400,{'error':'الحساب غير صالح'});return
   if uid==u['id']:c.close();self.send(400,{'error':'ما تقدر تتابع حسابك'});return
   if not c.execute('SELECT id FROM users WHERE id=? AND active=1',(uid,)).fetchone():c.close();self.send(404,{'error':'الحساب غير موجود'});return
   exists=c.execute('SELECT 1 FROM follows WHERE follower_id=? AND following_id=?',(u['id'],uid)).fetchone()
   if exists:c.execute('DELETE FROM follows WHERE follower_id=? AND following_id=?',(u['id'],uid));following=False
   else:c.execute('INSERT INTO follows(follower_id,following_id,created) VALUES(?,?,?)',(u['id'],uid,now));following=True
   c.commit()
   frow=c.execute('SELECT follower_display,follower_bonus FROM users WHERE id=?',(uid,)).fetchone()
   actual=c.execute('SELECT COUNT(*) FROM follows WHERE following_id=?',(uid,)).fetchone()[0]
   followers=frow['follower_display'] if frow['follower_display'] is not None else actual+frow['follower_bonus']
   c.close();self.send(200,{'following':following,'followers':followers});return
  if p=='/api/owner/account-settings':
   if not u or u['role']!='owner':c.close();self.send(403,{'error':'صلاحية الأونر مطلوبة'});return
   try:
    uid=int(d.get('userId',0)); verified=1 if d.get('verified') else 0
    raw=d.get('followerDisplay',d.get('followerBonus',None))
    display=None if raw is None or str(raw).strip()=='' else max(0,min(100000000,int(raw)))
   except Exception:c.close();self.send(400,{'error':'البيانات غير صالحة'});return
   cur=c.execute('UPDATE users SET verified=?,follower_display=? WHERE id=?',(verified,display,uid))
   if not cur.rowcount:c.close();self.send(404,{'error':'الحساب غير موجود'});return
   c.commit();c.close();self.send(200,{'ok':True});return
  if p=='/api/profile':
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   name=str(d.get('name',u['name'])).strip(); avatar=str(d.get('avatar',u['avatar'] or '')); bio=str(d.get('bio',u['bio'] or '')).strip(); banner=str(d.get('banner',u['banner'] or '')); username=str(d.get('username',u['username'])).strip().lstrip('@').lower()
   if not name or len(name)>30 or len(bio)>300 or len(avatar)>5_000_000 or len(banner)>5_000_000 or not (3<=len(username)<=20) or not all(x.isalnum() or x=='_' for x in username):c.close();self.send(400,{'error':'تحقق من الاسم واليوزر والنبذة والصور'});return
   try:c.execute('UPDATE users SET name=?,username=?,avatar=?,bio=?,banner=? WHERE id=?',(name,username,avatar,bio,banner,u['id']))
   except sqlite3.IntegrityError:c.close();self.send(409,{'error':'اسم المستخدم مستخدم بالفعل'});return
   c.commit();c.close();self.send(200,{'ok':True});return
  if p=='/api/auth/logout':
   ck=SimpleCookie();ck.load(self.headers.get('Cookie',''));m=ck.get('respect_session')
   if m:c.execute('DELETE FROM sessions WHERE token_hash=?',(hashlib.sha256(m.value.encode()).hexdigest(),))
   c.commit();c.close();self.send(200,{'ok':True},{'Set-Cookie':'respect_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0'});return
  if p=='/api/owner/verify':
   if not u or not OWNER_CODE or not hmac.compare_digest(str(d.get('code','')),OWNER_CODE):c.close();self.send(403,{'error':'رمز الأونر غير صحيح'});return
   ck=SimpleCookie(); ck.load(self.headers.get('Cookie','')); morsel=ck.get('respect_session')
   if not morsel:c.close();self.send(401,{'error':'سجّل الدخول أولاً'});return
   token_hash=hashlib.sha256(morsel.value.encode()).hexdigest()
   c.execute('UPDATE sessions SET owner_unlocked=1 WHERE token_hash=?',(token_hash,)); c.commit(); c.close();self.send(200,{'ok':True});return
  if p=='/api/migrate/posts':
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   items=d.get('posts',[])
   if not isinstance(items,list) or len(items)>1000:c.close();self.send(400,{'error':'دفعة الترحيل غير صالحة'});return
   imported=0
   for item in items:
    if not isinstance(item,dict) or str(item.get('handle','')).lstrip('@').lower()!=u['username']:continue
    legacy=str(item.get('id',''))
    if not legacy:continue
    text=str(item.get('text','')).strip()
    if not text or len(text)>1000:continue
    key=f"{u['id']}:{legacy}"
    try:
     cur=c.execute('INSERT INTO posts(user_id,text,image,created,legacy_key) VALUES(?,?,?,?,?)',(u['id'],text,str(item.get('image','')),int(item.get('created') or now),key));pid=cur.lastrowid;imported+=1
     for rep in (item.get('replies') or []):
      if isinstance(rep,dict) and str(rep.get('handle','')).lstrip('@').lower()==u['username'] and str(rep.get('text','')).strip():c.execute('INSERT INTO replies(post_id,user_id,text,created) VALUES(?,?,?,?)',(pid,u['id'],str(rep['text'])[:280],int(rep.get('created') or now)))
    except sqlite3.IntegrityError:pass
   c.commit();c.close();self.send(200,{'imported':imported});return
  if p=='/api/posts':
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   if c.execute("SELECT value FROM settings WHERE key='maintenance'").fetchone()[0]=='1' and u['role']!='owner':c.close();self.send(423,{'error':'تم قفل التطبيق لإجراء صيانة بسيطة'});return
   text=str(d.get('text','')).strip(); image=str(d.get('image',''))
   if not text or len(text)>1000:c.close();self.send(400,{'error':'نص التغريدة مطلوب'});return
   cur=c.execute('INSERT INTO posts(user_id,text,image,created) VALUES(?,?,?,?)',(u['id'],text,image,now));c.commit();pid=cur.lastrowid;c.close();self.send(200,{'id':pid});return
  if p.startswith('/api/posts/') and p.endswith('/view'):
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   try:pid=int(p.strip('/').split('/')[2])
   except Exception:c.close();self.send(400,{'error':'رقم التغريدة غير صالح'});return
   post=c.execute('SELECT user_id FROM posts WHERE id=?',(pid,)).fetchone()
   if not post:c.close();self.send(404,{'error':'التغريدة غير موجودة'});return
   # Count one view per signed-in account, and do not count the author's own view.
   if post['user_id']!=u['id']:
    c.execute('INSERT OR IGNORE INTO post_views(post_id,user_id,created) VALUES(?,?,?)',(pid,u['id'],now));c.commit()
   count=c.execute('SELECT COUNT(*) FROM post_views WHERE post_id=?',(pid,)).fetchone()[0]
   c.close();self.send(200,{'views':count});return
  if p.startswith('/api/posts/') and p.endswith(('/hide','/block','/report','/delete')):
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   try:pid=int(p.strip('/').split('/')[2])
   except Exception:c.close();self.send(400,{'error':'رقم التغريدة غير صالح'});return
   post=c.execute('SELECT id,user_id FROM posts WHERE id=?',(pid,)).fetchone()
   if not post:c.close();self.send(404,{'error':'التغريدة غير موجودة'});return
   action=p.strip('/').split('/')[3]
   if action=='hide':
    c.execute('INSERT OR IGNORE INTO post_hides(post_id,user_id,created) VALUES(?,?,?)',(pid,u['id'],now))
   elif action=='block':
    if post['user_id']==u['id']:c.close();self.send(400,{'error':'لا يمكنك حظر حسابك'});return
    c.execute('INSERT OR IGNORE INTO user_blocks(blocker_id,blocked_id,created) VALUES(?,?,?)',(u['id'],post['user_id'],now))
   elif action=='report':
    reason=str(d.get('reason','')).strip()[:120];details=str(d.get('details','')).strip()[:2000]
    if not reason:c.close();self.send(400,{'error':'سبب البلاغ مطلوب'});return
    c.execute("INSERT INTO post_reports(post_id,reporter_id,reason,details,created) VALUES(?,?,?,?,?) ON CONFLICT(post_id,reporter_id) DO UPDATE SET reason=excluded.reason,details=excluded.details,status='new',created=excluded.created",(pid,u['id'],reason,details,now))
   elif action=='delete':
    if post['user_id']!=u['id']:c.close();self.send(403,{'error':'يمكن لصاحب التغريدة حذفها فقط'});return
    c.execute('DELETE FROM posts WHERE id=?',(pid,))
   c.commit();c.close();self.send(200,{'ok':True});return
  if p=='/api/owner/reports/status':
   if not u or u['role']!='owner':c.close();self.send(403,{'error':'الأونر فقط'});return
   c.execute("UPDATE post_reports SET status=? WHERE id=?",(str(d.get('status','reviewed'))[:30],int(d.get('id',0))))
   c.commit();c.close();self.send(200,{'ok':True});return
  if p.startswith('/api/posts/') and p.endswith(('/like','/repost','/reply')):
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   parts=p.strip('/').split('/'); pid=int(parts[2]); action=parts[3]
   if c.execute("SELECT value FROM settings WHERE key='maintenance'").fetchone()[0]=='1' and u['role']!='owner':c.close();self.send(423,{'error':'التطبيق في وضع الصيانة'});return
   if not c.execute('SELECT id FROM posts WHERE id=?',(pid,)).fetchone():c.close();self.send(404,{'error':'التغريدة غير موجودة'});return
   if action=='like':
    exists=c.execute('SELECT 1 FROM likes WHERE post_id=? AND user_id=?',(pid,u['id'])).fetchone()
    c.execute('DELETE FROM likes WHERE post_id=? AND user_id=?',(pid,u['id'])) if exists else c.execute('INSERT INTO likes VALUES(?,?,?)',(pid,u['id'],now))
   elif action=='repost':
    exists=c.execute('SELECT 1 FROM reposts WHERE post_id=? AND user_id=?',(pid,u['id'])).fetchone()
    c.execute('DELETE FROM reposts WHERE post_id=? AND user_id=?',(pid,u['id'])) if exists else c.execute('INSERT INTO reposts VALUES(?,?,?)',(pid,u['id'],now))
   else:
    text=str(d.get('text','')).strip()
    if not text or len(text)>280:c.close();self.send(400,{'error':'الرد مطلوب وبحد أقصى 280 حرفاً'});return
    c.execute('INSERT INTO replies(post_id,user_id,text,created) VALUES(?,?,?,?)',(pid,u['id'],text,now))
   c.commit();c.close();self.send(200,{'ok':True});return
  if p=='/api/suggestions':
   if c.execute("SELECT value FROM settings WHERE key='maintenance'").fetchone()[0]=='1':c.close();self.send(423,{'error':'التطبيق في وضع الصيانة'});return
   if not u:c.close();self.send(401,{'error':'يلزم تسجيل الدخول'});return
   text=str(d.get('body','')).strip()
   if not text or len(text)>4000:c.close();self.send(400,{'error':'اكتب اقتراحاً صالحاً'});return
   c.execute('INSERT INTO suggestions(user_id,body,created) VALUES(?,?,?)',(u['id'],text,now));c.commit();c.close();self.send(200,{'ok':True});return
  if p=='/api/owner/maintenance':
   if not u or u['role']!='owner':c.close();self.send(403,{'error':'الأونر فقط'});return
   value='1' if d.get('locked') else '0';c.execute("UPDATE settings SET value=? WHERE key='maintenance'",(value,));c.commit();c.close();self.send(200,{'maintenance':value=='1'});return
  if p=='/api/owner/permissions':
   if not u or u['role']!='owner':c.close();self.send(403,{'error':'الأونر فقط'});return
   uid=int(d.get('userId',0)); role='admin' if d.get('admin') else 'user'; a=int(bool(d.get('canNews'))); s=int(bool(d.get('canSuggestions')))
   c.execute("UPDATE users SET role=?,can_news=?,can_suggestions=? WHERE id=? AND role!='owner'",(role,a,s,uid));c.commit();c.close();self.send(200,{'ok':True});return
  if p=='/api/admin/news':
   if not u or not (u['role']=='owner' or (u['role']=='admin' and u['can_news'])):c.close();self.send(403,{'error':'صلاحية نشر الأخبار غير ممنوحة'});return
   title=str(d.get('title','')).strip();body=str(d.get('body','')).strip()
   if not title or not body:c.close();self.send(400,{'error':'العنوان والمحتوى مطلوبان'});return
   c.execute('INSERT INTO news(title,body,author_id,created) VALUES(?,?,?,?)',(title,body,u['id'],now));c.commit();c.close();self.send(200,{'ok':True});return
  if p=='/api/admin/suggestions/status':
   if not u or not (u['role']=='owner' or (u['role']=='admin' and u['can_suggestions'])):c.close();self.send(403,{'error':'ليس لديك صلاحية'});return
   c.execute('UPDATE suggestions SET status=? WHERE id=?',(str(d.get('status','reviewed')),int(d.get('id',0))));c.commit();c.close();self.send(200,{'ok':True});return
  c.close();self.send(404,{'error':'المسار غير موجود'})

def main():
 init(); print(f'RESPECT APP backend listening on {HOST}:{PORT}; database={DB}')
 ThreadingHTTPServer((HOST,PORT),H).serve_forever()
if __name__=='__main__':main()
