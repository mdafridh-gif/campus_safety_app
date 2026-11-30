"""Campus Safety API and local development server (Python standard library only)."""
from __future__ import annotations
import psycopg
import base64, hashlib, hmac, json, mimetypes, os, re, secrets, time, uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

ROOT = Path(__file__).resolve().parent
PORT = int(os.environ.get("PORT", "8000"))
SOS_PHONE = os.environ.get("SOS_PHONE", "")

def now(): return datetime.now(timezone.utc).isoformat(timespec="seconds")
def hash_password(password,salt=None):
    salt=salt or secrets.token_bytes(16); digest=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,310_000); return salt.hex()+":"+digest.hex()
def verify_password(password,encoded):
    try:salt_hex,digest_hex=encoded.split(":",1); return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",password.encode(),bytes.fromhex(salt_hex),310_000).hex(),digest_hex)
    except (ValueError,TypeError):return False
def public_user(r):
    register=r["register_number"] if "register_number" in r.keys() else r["student_id"]
    return {"id":r["id"],"name":r["name"],"role":r["role"],"student_id":register or "","register_number":register or "","department":r["department"] or "","phone":r["phone"] or "","year_of_study":r["year_of_study"] or ""}
class Row(dict):
    def __getitem__(self, key):
        return tuple(self.values())[key] if isinstance(key, int) else super().__getitem__(key)
def row_factory(cursor):
    names=[col.name for col in cursor.description] if cursor.description else []
    return lambda values: Row(zip(names, values))
class DB:
    def __enter__(self):
        self.conn=psycopg.connect(os.environ["DATABASE_URL"], sslmode="require", prepare_threshold=None, connect_timeout=10, row_factory=row_factory)
        self.conn.execute("SET LOCAL search_path TO campus_app_private, pg_catalog")
        return self
    def __exit__(self, typ, value, tb):
        try:
            if typ: self.conn.rollback()
            else: self.conn.commit()
        finally: self.conn.close()
    def execute(self, sql, params=()):
        sql=sql.replace(" COLLATE NOCASE", "").replace("?", "%s")
        return self.conn.execute(sql, params)
    def commit(self): self.conn.commit()
def connect(): return DB()
def token_hash(token): return hashlib.sha256(token.encode()).hexdigest()
def bootstrap_admin(c, email, password):
    configured=os.environ.get("ADMIN_BOOTSTRAP_PASSWORD", "")
    admin_email=os.environ.get("ADMIN_EMAIL", "admin@campus.edu").strip().lower()
    if email==admin_email and len(configured)>=12 and hmac.compare_digest(password.encode(),configured.encode()):
        c.execute("INSERT INTO users(id,email,password_hash,name,role,department,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING", ("USR-ADMIN",email,hash_password(configured),"Campus Administrator","administrator","Administration",now(),now()))
def seed_contacts(c):
    if SOS_PHONE:
        c.execute("INSERT INTO contacts VALUES(?,?,?,?,?,?,1) ON CONFLICT DO NOTHING",("CON-1","Campus Security Control","Security",SOS_PHONE,None,1))
def rowdict(r): return dict(r) if r else None
def incident(c,iid):
    r=c.execute("SELECT * FROM incidents WHERE id=?",(iid,)).fetchone()
    if not r:return None
    d=rowdict(r); d["timeline"]=[rowdict(x) for x in c.execute("SELECT * FROM timeline WHERE incident_id=? ORDER BY created_at",(iid,))]; d["evidence"]=[rowdict(x) for x in c.execute("SELECT * FROM evidence WHERE incident_id=? ORDER BY created_at DESC",(iid,))]; d["calls"]=[rowdict(x) for x in c.execute("SELECT * FROM calls WHERE incident_id=? ORDER BY started_at DESC",(iid,))]; d["notifications"]=[rowdict(x) for x in c.execute("SELECT * FROM notifications WHERE incident_id=? ORDER BY sent_at DESC",(iid,))]; return d
def add_event(c,iid,actor,event,desc):
    t=now(); c.execute("INSERT INTO timeline VALUES(?,?,?,?,?,?,?)",(str(uuid.uuid4()),iid,actor.get("id"),actor.get("name"),event,desc,t)); c.execute("INSERT INTO audit_logs VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),actor.get("id"),iid,event,desc,t))

class Handler(BaseHTTPRequestHandler):
    server_version="CampusSafety/1.0"
    def log_message(self,fmt,*args): print("%s - %s"%(self.address_string(),fmt%args))
    def send_json(self,data,status=200):
        body=json.dumps(data,ensure_ascii=False).encode(); self.send_response(status); self.send_header("Content-Type","application/json; charset=utf-8"); self.send_header("Content-Length",str(len(body))); self.send_header("Cache-Control","no-store"); self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Content-Security-Policy","default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; connect-src 'self'"); self.end_headers(); self.wfile.write(body)
    def body(self):
        n=int(self.headers.get("Content-Length",0))
        if n>4_000_000: raise ValueError("Request body is too large.")
        return json.loads(self.rfile.read(n) or b"{}")
    def auth(self,roles=None):
        token=self.headers.get("Authorization","").removeprefix("Bearer ")
        with connect() as c:
            r=c.execute("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>? AND u.status='active'",(token_hash(token),time.time())).fetchone()
        if not token or not r: raise PermissionError("Please sign in again.")
        u=public_user(r)
        if roles and u["role"] not in roles: raise PermissionError("You do not have access to this action.")
        return u
    def do_GET(self):
        path=urlparse(self.path).path
        if path=="/api/health":
            try:
                with connect() as c: c.execute("SELECT count(*) FROM users").fetchone()
                return self.send_json({"ok":True,"database":"connected"})
            except Exception: return self.send_json({"ok":False,"database":"unavailable"},503)
        if not path.startswith("/api/"): return self.static(path)
        try:
            u=self.auth(); q=parse_qs(urlparse(self.path).query)
            with connect() as c:
                if path=="/api/location/classroom-photo":
                    if u["role"]!="administrator":raise PermissionError("Administrator access required.")
                    photo=ROOT/"assests"/"classroom.jpeg"
                    if not photo.is_file():return self.send_json({"error":"Classroom photo is unavailable."},404)
                    data=photo.read_bytes(); self.send_response(200); self.send_header("Content-Type","image/jpeg"); self.send_header("Content-Length",str(len(data))); self.send_header("Cache-Control","private, no-store"); self.send_header("X-Content-Type-Options","nosniff"); self.end_headers(); self.wfile.write(data); return
                if path=="/api/me": seed_contacts(c); return self.send_json({"user":u,"contacts":[rowdict(x) for x in c.execute("SELECT * FROM contacts WHERE is_active=1 ORDER BY priority")]})
                if path=="/api/incidents":
                    terms=[]; vals=[]
                    if u["role"]=="student": terms.append("user_id=?"); vals.append(u["id"])
                    for key,col in [("status","status"),("type","incident_type"),("student","student_name"),("officer","assigned_to")]:
                        v=q.get(key,[""])[0]
                        if v: terms.append(f"{col} LIKE ?" if key in ("student","officer") else f"{col}=?"); vals.append(f"%{v}%" if key in ("student","officer") else v)
                    w=(" WHERE "+" AND ".join(terms)) if terms else ""; rows=[rowdict(x) for x in c.execute("SELECT * FROM incidents"+w+" ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'acknowledged' THEN 1 WHEN 'responding' THEN 2 ELSE 3 END, started_at DESC",vals)]
                    for r in rows:r["timeline"]=[rowdict(x) for x in c.execute("SELECT * FROM timeline WHERE incident_id=? ORDER BY created_at DESC LIMIT 5",(r["id"],))]
                    return self.send_json({"incidents":rows})
                if path.startswith("/api/incidents/"):
                    parts=path.split("/"); iid=parts[3]; d=incident(c,iid)
                    if not d:return self.send_json({"error":"Incident not found"},404)
                    if u["role"]=="student" and d["user_id"]!=u["id"]: raise PermissionError("You do not have access to this incident.")
                    return self.send_json({"incident":d})
                if path=="/api/admin/dashboard":
                    if u["role"]=="student": raise PermissionError("Administrator access required.")
                    counts={r[0]:r[1] for r in c.execute("SELECT status,count(*) FROM incidents GROUP BY status")}; active=[rowdict(x) for x in c.execute("SELECT * FROM incidents WHERE status IN ('active','acknowledged','responding') ORDER BY started_at")]
                    today=datetime.now(timezone.utc).date().isoformat(); today_count=c.execute("SELECT count(*) FROM incidents WHERE substr(started_at,1,10)=?",(today,)).fetchone()[0]; resolved_today=c.execute("SELECT count(*) FROM incidents WHERE status='resolved' AND substr(resolved_at,1,10)=?",(today,)).fetchone()[0]
                    responded=c.execute("SELECT AVG(EXTRACT(EPOCH FROM (t.created_at::timestamptz-i.started_at::timestamptz))) FROM incidents i JOIN timeline t ON t.incident_id=i.id AND t.event_type='RESPONDING' WHERE i.status IN ('responding','resolved')").fetchone()[0]
                    resolution=c.execute("SELECT AVG(EXTRACT(EPOCH FROM (resolved_at::timestamptz-started_at::timestamptz))) FROM incidents WHERE resolved_at IS NOT NULL").fetchone()[0]
                    return self.send_json({"metrics":{"active":sum(counts.get(s,0) for s in ('active','acknowledged','responding')),"today":today_count,"awaiting":counts.get('active',0),"resolved":resolved_today,"total":sum(counts.values()),"cancelled":counts.get('cancelled',0),"resolved_total":counts.get('resolved',0),"avg_response_seconds":int(responded or 0),"avg_resolution_seconds":int(resolution or 0)},"active":active,"categories":[rowdict(x) for x in c.execute("SELECT incident_type name,count(*) value FROM incidents GROUP BY incident_type ORDER BY value DESC")],"locations":[rowdict(x) for x in c.execute("SELECT location_name name,count(*) value FROM incidents GROUP BY location_name ORDER BY value DESC LIMIT 6")]})
                if path=="/api/notifications": return self.send_json({"notifications":[rowdict(x) for x in c.execute("SELECT * FROM notifications WHERE recipient_id=? ORDER BY sent_at DESC LIMIT 50",(u["id"],))]})
                if path.startswith("/api/evidence/"):
                    eid=path.rsplit("/",1)[-1]; e=c.execute("SELECT e.*,i.user_id FROM evidence e JOIN incidents i ON i.id=e.incident_id WHERE e.id=?",(eid,)).fetchone()
                    if not e or e["upload_status"]!="uploaded":return self.send_json({"error":"Evidence file not found."},404)
                    if u["role"]=="student" and e["user_id"]!=u["id"]:raise PermissionError("You do not have access to this evidence.")
                    obj=c.execute("SELECT payload FROM evidence_bytes WHERE evidence_id=?",(eid,)).fetchone()
                    if not obj:return self.send_json({"error":"Evidence file is unavailable."},404)
                    data=bytes(obj["payload"]); media_type=mimetypes.guess_type(e["filename"])[0] or "application/octet-stream"
                    if e["type"]=="audio" and e["filename"].lower().endswith(".webm"):media_type="audio/webm"
                    elif e["type"]=="video" and e["filename"].lower().endswith(".webm"):media_type="video/webm"
                    self.send_response(200); self.send_header("Content-Type",media_type); self.send_header("Content-Length",str(len(data))); self.send_header("Content-Disposition",f'attachment; filename="{re.sub(r"[^A-Za-z0-9._-]", "_", e["filename"])}"'); self.send_header("Cache-Control","private, no-store"); self.send_header("X-Content-Type-Options","nosniff"); self.end_headers(); self.wfile.write(data); return
                if path=="/api/admin/reports":
                    if u["role"]=="student": raise PermissionError("Administrator access required.")
                    return self.send_json({"categories":[rowdict(x) for x in c.execute("SELECT incident_type name,count(*) value FROM incidents GROUP BY incident_type")],"locations":[rowdict(x) for x in c.execute("SELECT location_name name,count(*) value FROM incidents GROUP BY location_name")],"statuses":[rowdict(x) for x in c.execute("SELECT status name,count(*) value FROM incidents GROUP BY status")]})
                if path=="/api/admin/audit":
                    if u["role"]=="student":raise PermissionError("Administrator access required.")
                    return self.send_json({"events":[rowdict(x) for x in c.execute("SELECT a.*,i.student_name,i.id AS display_id FROM audit_logs a LEFT JOIN incidents i ON i.id=a.incident_id ORDER BY a.created_at DESC LIMIT 200")]})
            return self.send_json({"error":"Not found"},404)
        except PermissionError as e:return self.send_json({"error":str(e)},403)
        except Exception as e: print("API error",type(e).__name__); return self.send_json({"error":"Request could not be completed. Check backend logs."},500)
    def do_POST(self):
        path=urlparse(self.path).path
        try:
            data=self.body()
            if path=="/api/auth/login":
                email=str(data.get("email","")).strip().lower()[:254]; password=str(data.get("password","")); expected_role=str(data.get("expected_role", ""))
                with connect() as c:
                    t0=time.time()
                    c.execute("INSERT INTO login_attempts VALUES(?,1,?) ON CONFLICT(email) DO UPDATE SET attempts=CASE WHEN login_attempts.window_start<? THEN 1 ELSE login_attempts.attempts+1 END, window_start=CASE WHEN login_attempts.window_start<? THEN EXCLUDED.window_start ELSE login_attempts.window_start END",(email,t0,t0-300,t0-300))
                    attempts=c.execute("SELECT attempts FROM login_attempts WHERE email=?",(email,)).fetchone()[0]
                    if attempts>8:return self.send_json({"error":"Too many sign in attempts. Try again in a few minutes."},429)
                    bootstrap_admin(c,email,password)
                    r=c.execute("SELECT * FROM users WHERE email=?",(email,)).fetchone()
                    if not r or r["status"]!="active" or (expected_role and r["role"]!=expected_role) or not verify_password(password,r["password_hash"]):return self.send_json({"error":"Email or password is incorrect for this sign-in."},401)
                    u=public_user(r); t=now(); c.execute("UPDATE users SET last_login_at=?,updated_at=? WHERE id=?",(t,t,u["id"])); c.execute("INSERT INTO audit_logs VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),u["id"],None,"LOGIN",f"{u['role']} signed in",t))
                    c.execute("DELETE FROM login_attempts WHERE email=?",(email,)); c.execute("DELETE FROM sessions WHERE expires<?",(t0,)); token=secrets.token_urlsafe(32); c.execute("INSERT INTO sessions VALUES(?,?,?)",(token_hash(token),u["id"],t0+8*3600)); seed_contacts(c); c.commit()
                return self.send_json({"token":token,"user":u})
            if path=="/api/auth/register":
                name=" ".join(str(data.get("name", "")).split()); register_number=str(data.get("register_number", "")).strip().upper(); department=str(data.get("department", "")).strip(); phone=str(data.get("phone", "")).strip(); year=str(data.get("year_of_study", "")).strip(); email=str(data.get("email", "")).strip().lower(); password=str(data.get("password", ""))
                valid_years={"1st Year","2nd Year","3rd Year","4th Year","5th Year","6th Year","Postgraduate","Other"}
                if not name or len(name)>120:return self.send_json({"error":"Enter your name (up to 120 characters)."},422)
                if not re.fullmatch(r"[A-Z0-9/-]{3,32}",register_number):return self.send_json({"error":"Enter a register number (3–32 letters, numbers, hyphens, or slashes)."},422)
                if not department or len(department)>120:return self.send_json({"error":"Enter your department (up to 120 characters)."},422)
                if not re.fullmatch(r"[+0-9() .-]{7,24}",phone):return self.send_json({"error":"Enter a valid phone number."},422)
                if year not in valid_years:return self.send_json({"error":"Select your year of study."},422)
                if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):return self.send_json({"error":"Enter a valid email address."},422)
                if email==os.environ.get("ADMIN_EMAIL","admin@campus.edu").strip().lower():return self.send_json({"error":"This email is reserved."},422)
                if len(password)<8:return self.send_json({"error":"Password must be at least 8 characters."},422)
                t=now(); uid="USR-"+secrets.token_hex(6).upper(); student_id=register_number
                try:
                    with connect() as c:
                        c.execute("INSERT INTO users(id,email,password_hash,name,role,student_id,register_number,department,phone,year_of_study,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,'active',?,?)",(uid,email,hash_password(password),name,"student",student_id,student_id,department,phone,year,t,t)); c.execute("INSERT INTO audit_logs VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),uid,None,"STUDENT_REGISTERED","Student account created",t)); c.commit()
                except psycopg.errors.UniqueViolation:return self.send_json({"error":"An account already exists for this email or student ID."},409)
                return self.send_json({"ok":True,"message":"Student account created. Sign in with your email and password."},201)
            u=self.auth()
            if path=="/api/auth/logout":
                token=self.headers.get("Authorization","").removeprefix("Bearer "); t=now()
                with connect() as c:c.execute("INSERT INTO audit_logs VALUES(?,?,?,?,?,?)",(str(uuid.uuid4()),u["id"],None,"LOGOUT",f"{u['role']} signed out",t)); c.commit()
                with connect() as c: c.execute("DELETE FROM sessions WHERE token_hash=?",(token_hash(token),))
                return self.send_json({"ok":True})
            with connect() as c:
                if path=="/api/incidents":
                    if u["role"]!="student": raise PermissionError("Only a student account can activate a student SOS.")
                    request_id=str(data.get("client_request_id", ""))[:80]
                    previous=c.execute("SELECT id,user_id FROM incidents WHERE client_request_id=?",(request_id,)).fetchone() if request_id else None
                    if previous:
                        if previous["user_id"]!=u["id"]:raise PermissionError("This alert request belongs to another account.")
                        return self.send_json({"incident":incident(c,previous["id"]),"delivery":"confirmed","message":"Demo alert recorded in database; human response not confirmed."},200)
                    iid="INC-"+datetime.now().strftime("%Y%m%d")+"-"+secrets.token_hex(3).upper(); t=now(); kind=str(data.get("incident_type") or "SOS / Personal Safety")[:80]; desc=str(data.get("description", ""))[:1500]
                    c.execute("INSERT INTO incidents(id,client_request_id,user_id,student_name,student_id,department,phone,incident_type,status,latitude,longitude,accuracy,location_name,description,started_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(iid,request_id or None,u["id"],u["name"],u["student_id"],u["department"],u["phone"],kind,"active",data.get("latitude"),data.get("longitude"),data.get("accuracy"),str(data.get("location_name", "Location pending"))[:180],desc,t,t,t)); add_event(c,iid,u,"SOS_ACTIVATED","SOS activated by student."); add_event(c,iid,u,"INCIDENT_CREATED","Emergency incident recorded; awaiting security acknowledgement.")
                    for rec in [r["id"] for r in c.execute("SELECT id FROM users WHERE role='administrator' AND status='active'")]:
                        c.execute("INSERT INTO notifications VALUES(?,?,?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),iid,rec,"Campus emergency",f"{kind} reported by {u['name']}. Location: {data.get('location_name') or 'Pending'}.","in_app","sent",0,t,None))
                    if SOS_PHONE: c.execute("INSERT INTO calls VALUES(?,?,?,?,?,?,?,?)",(str(uuid.uuid4()),iid,None,SOS_PHONE,"initiated",t,None,0)); add_event(c,iid,u,"CALL_INITIATED","Configured emergency dialer workflow requested; call not verified.")
                    response=incident(c,iid); c.commit(); return self.send_json({"incident":response,"delivery":"confirmed","message":"Demo alert recorded in database; human response not confirmed."},201)
                if path.startswith("/api/incidents/"):
                    parts=path.split("/"); iid=parts[3]; action=parts[4] if len(parts)>4 else ""; r=c.execute("SELECT * FROM incidents WHERE id=?",(iid,)).fetchone()
                    if not r:return self.send_json({"error":"Incident not found"},404)
                    if u["role"]=="student" and r["user_id"]!=u["id"]: raise PermissionError("You do not have access to this incident.")
                    if u["role"]=="student" and action not in ("cancel","evidence","location"): raise PermissionError("Security access required.")
                    if action=="location":
                        if u["role"]!="student" or r["user_id"]!=u["id"]:raise PermissionError("Only the reporting student can share a location.")
                        try:lat=float(data["latitude"]); lon=float(data["longitude"]); accuracy=max(0,float(data.get("accuracy",0)))
                        except Exception:return self.send_json({"error":"Valid coordinates are required."},422)
                        if not (-90<=lat<=90 and -180<=lon<=180):return self.send_json({"error":"Coordinates are outside valid bounds."},422)
                        loc=str(data.get("location_name") or "Shared device location")[:180]; c.execute("UPDATE incidents SET latitude=?,longitude=?,accuracy=?,location_name=?,updated_at=? WHERE id=?",(lat,lon,accuracy,loc,now(),iid)); add_event(c,iid,u,"LOCATION_RECEIVED",f"Location shared by student (accuracy ±{round(accuracy)} m)."); response=incident(c,iid); c.commit(); return self.send_json({"incident":response})
                    if action=="acknowledge": status="acknowledged"; event="ACKNOWLEDGED"
                    elif action=="assign": status=r["status"]; assignee=str(data.get("responder") or data.get("officer") or u["name"])[:120]; c.execute("UPDATE incidents SET assigned_to=?,updated_at=? WHERE id=?",(assignee,now(),iid)); event="RESPONDER_ASSIGNED"; desc=f"Incident assigned to responder {assignee}."
                    elif action=="respond": status="responding"; event="RESPONDING"
                    elif action=="arrive": status="responding"; event="OFFICER_ARRIVED"
                    elif action=="resolve":
                        if not str(data.get("notes", "")).strip():return self.send_json({"error":"Resolution notes are required."},422)
                        status="resolved"; event="RESOLVED"; c.execute("UPDATE incidents SET resolved_at=? WHERE id=?",(now(),iid))
                    elif action=="cancel":
                        if r["status"] not in ("active","acknowledged"): return self.send_json({"error":"This incident can no longer be cancelled."},409)
                        status="cancelled"; event="CANCELLED"
                    elif action=="status":
                        status=str(data.get("status", "")); allowed={"acknowledged":"ACKNOWLEDGED","responding":"RESPONDING","resolved":"RESOLVED","cancelled":"CANCELLED"}
                        if status not in allowed: return self.send_json({"error":"Invalid status transition."},422)
                        event=allowed[status]
                    elif action=="evidence":
                        typ=str(data.get("type", "text")); name=Path(str(data.get("filename", "Student note"))).name[:180]; detail=str(data.get("description", ""))[:1500]; t=now(); supplied_id=str(data.get("evidence_id") or "");
                        if supplied_id and not re.fullmatch(r"EVD-[A-F0-9]{8}",supplied_id):return self.send_json({"error":"Invalid evidence ID."},422)
                        eid=supplied_id or "EVD-"+secrets.token_hex(4).upper(); payload=data.get("file_base64"); size=0; checksum=None; stored=str(data.get("upload_status", "metadata_only"))
                        if typ not in ("text","audio","photo","video"):return self.send_json({"error":"Unsupported evidence type."},422)
                        if supplied_id and not c.execute("SELECT id FROM evidence WHERE id=? AND incident_id=?",(eid,iid)).fetchone():return self.send_json({"error":"Evidence item not found for this incident."},404)
                        if payload:
                            if typ=="text":return self.send_json({"error":"Text notes do not accept a file."},422)
                            encoded=str(payload)
                            if len(encoded)>((2*1024*1024+2)//3)*4:return self.send_json({"error":"Evidence file must be under 2 MB."},413)
                            try:blob=base64.b64decode(encoded,validate=True)
                            except Exception:return self.send_json({"error":"Evidence encoding is invalid."},422)
                            if not blob or len(blob)>2*1024*1024:return self.send_json({"error":"Evidence file must be under 2 MB."},413)
                            checksum=hashlib.sha256(blob).hexdigest(); size=len(blob); stored="uploaded"
                        if supplied_id:
                            if not payload and stored not in ("recording","uploading","failed","metadata_only"):return self.send_json({"error":"Invalid evidence status."},422)
                            c.execute("UPDATE evidence SET filename=?,file_size=CASE WHEN ?>0 THEN ? ELSE file_size END,duration=COALESCE(?,duration),upload_status=?,checksum=COALESCE(?,checksum) WHERE id=? AND incident_id=?",(name,size,size,data.get("duration"),stored,checksum,eid,iid))
                            event="EVIDENCE_UPLOADED" if payload else ("EVIDENCE_CAPTURE_STARTED" if stored=="recording" else "EVIDENCE_UPLOAD_STATUS")
                            description=f"{typ.title()} evidence {('uploaded' if payload else stored)}: {name}. {detail}".strip()
                        else:
                            if not payload and stored not in ("recording","uploading","failed","metadata_only"):return self.send_json({"error":"Invalid evidence status."},422)
                            c.execute("INSERT INTO evidence(id,incident_id,type,filename,file_size,duration,upload_status,checksum,created_at) VALUES(?,?,?,?,?,?,?,?,?)",(eid,iid,typ,name,size,data.get("duration"),stored,checksum,t)); event="EVIDENCE_UPLOADED" if payload else ("EVIDENCE_CAPTURE_STARTED" if stored=="recording" else "EVIDENCE_METADATA"); description=f"{typ.title()} evidence {('uploaded' if payload else stored)}: {name}. {detail}".strip()
                        if payload: c.execute("INSERT INTO evidence_bytes VALUES(?,?) ON CONFLICT(evidence_id) DO UPDATE SET payload=EXCLUDED.payload",(eid,blob))
                        add_event(c,iid,u,event,description); response=incident(c,iid); c.commit(); return self.send_json({"incident":response,"evidence_id":eid},201 if not supplied_id else 200)
                    else:return self.send_json({"error":"Unknown incident action"},404)
                    note=str(data.get("notes", ""))[:1500]
                    c.execute("UPDATE incidents SET status=?,resolution_notes=CASE WHEN ?<>'' THEN ? ELSE resolution_notes END,updated_at=? WHERE id=?",(status,note,note,now(),iid)); add_event(c,iid,u,event,str(data.get("description") or note or f"Incident marked {status}.")[:1500]); c.execute("INSERT INTO actions VALUES(?,?,?,?,?,?,?)",(str(uuid.uuid4()),iid,u["id"],u["name"],event,note,now())); response=incident(c,iid); c.commit(); return self.send_json({"incident":response})
                if path=="/api/notifications/read":
                    c.execute("UPDATE notifications SET is_read=1,read_at=? WHERE id=? AND recipient_id=?",(now(),data.get("id"),u["id"])); return self.send_json({"ok":True})
            return self.send_json({"error":"Not found"},404)
        except PermissionError as e:return self.send_json({"error":str(e)},403)
        except Exception as e: print("API error",type(e).__name__); return self.send_json({"error":"Request could not be completed. Check backend logs."},500)
    def static(self,path):
        allowed={"/":"index.html","/index.html":"index.html","/app.js":"app.js","/styles.css":"styles.css"}
        if path not in allowed:return self.send_json({"error":"Not found"},404)
        p=ROOT/"public"/allowed[path]; b=p.read_bytes(); self.send_response(200); self.send_header("Content-Type",mimetypes.guess_type(p.name)[0] or "application/octet-stream"); self.send_header("Content-Length",str(len(b))); self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Content-Security-Policy","default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; script-src 'self'; connect-src 'self'"); self.end_headers(); self.wfile.write(b)

if __name__=="__main__":
    print(f"Campus Safety is running at http://localhost:{PORT}"); ThreadingHTTPServer(("127.0.0.1",PORT),Handler).serve_forever()
