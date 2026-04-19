import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import sqlite3, serial, serial.tools.list_ports, struct, threading, time, os, calendar, hashlib, re, json
import logging, logging.handlers, shutil, glob, base64, secrets, contextlib, traceback, queue
from datetime import datetime, date, timedelta
from urllib.request import Request, urlopen
from http.server import HTTPServer, BaseHTTPRequestHandler

# ── Optional libs ──────────────────────────────────────────────────────────────
try: import pywhatkit as pwk; PYWHATKIT_OK=True
except: PYWHATKIT_OK=False
try: import sv_ttk; SVTTK_OK=True
except: SVTTK_OK=False
try:
    from cryptography.fernet import Fernet, InvalidToken
    CRYPTO_OK=True
except: CRYPTO_OK=False
try: import requests; REQUESTS_OK=True
except: REQUESTS_OK=False
try: import openpyxl; from openpyxl.styles import Font,PatternFill,Alignment,Border,Side; EXCEL_OK=True
except: EXCEL_OK=False
try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib import colors
    from reportlab.lib.units import cm
    from reportlab.platypus import SimpleDocTemplate,Table,TableStyle,Paragraph,Spacer
    from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    PDF_OK=True
except: PDF_OK=False
try:
    import matplotlib; matplotlib.use("TkAgg")
    import matplotlib.pyplot as plt
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    import matplotlib.ticker as mticker
    CHART_OK=True
except: CHART_OK=False

APP_DIR=os.path.dirname(os.path.abspath(__file__))
DB_PATH=os.path.join(APP_DIR,"production.db")
LOG_DIR=os.path.join(APP_DIR,"logs")
BACKUP_DIR=os.path.join(APP_DIR,"backups")
KEY_PATH=os.path.join(APP_DIR,".app.key")
os.makedirs(LOG_DIR,exist_ok=True)
os.makedirs(BACKUP_DIR,exist_ok=True)

# ── Logging ──────────────────────────────────────────────────────────────────
def _setup_logger():
    log=logging.getLogger("plc_app")
    if log.handlers: return log
    log.setLevel(logging.INFO)
    fmt=logging.Formatter("%(asctime)s [%(levelname)s] %(message)s","%Y-%m-%d %H:%M:%S")
    fh=logging.handlers.RotatingFileHandler(os.path.join(LOG_DIR,"app.log"),
        maxBytes=1_000_000,backupCount=5,encoding="utf-8")
    fh.setFormatter(fmt); log.addHandler(fh)
    ch=logging.StreamHandler(); ch.setFormatter(fmt); log.addHandler(ch)
    return log
LOG=_setup_logger()

# ── DB connection context manager ────────────────────────────────────────────
@contextlib.contextmanager
def db_conn():
    """Safe SQLite connection with automatic commit/rollback and close."""
    conn=sqlite3.connect(DB_PATH,timeout=15)
    try:
        yield conn
        conn.commit()
    except Exception:
        try: conn.rollback()
        except Exception: pass
        raise
    finally:
        try: conn.close()
        except Exception: pass

# ── Secret key management (Fernet) ───────────────────────────────────────────
def _get_or_create_fernet():
    """Create/load a local Fernet key for encrypting sensitive settings."""
    if not CRYPTO_OK: return None
    try:
        if os.path.exists(KEY_PATH):
            with open(KEY_PATH,"rb") as f: key=f.read().strip()
        else:
            key=Fernet.generate_key()
            with open(KEY_PATH,"wb") as f: f.write(key)
            try: os.chmod(KEY_PATH,0o600)
            except Exception: pass
        return Fernet(key)
    except Exception as e:
        LOG.warning(f"Fernet init failed: {e}"); return None
_FERNET=_get_or_create_fernet()

def enc_secret(plain:str)->str:
    if not plain: return ""
    if not _FERNET: return plain  # graceful: stored as-is when cryptography missing
    try: return "enc:"+_FERNET.encrypt(plain.encode("utf-8")).decode("ascii")
    except Exception: return plain

def dec_secret(stored:str)->str:
    if not stored: return ""
    if not stored.startswith("enc:"): return stored
    if not _FERNET: return ""
    try: return _FERNET.decrypt(stored[4:].encode("ascii")).decode("utf-8")
    except Exception: return ""

# ── DB helpers ────────────────────────────────────────────────────────────────
# Legacy hash (sha256, no salt) — kept only for backwards-compatible verify
def _legacy_sha256(pw): return hashlib.sha256(pw.encode("utf-8")).hexdigest()

def _hash_pw(pw:str,salt:bytes=None)->str:
    """PBKDF2-HMAC-SHA256, 200k iterations, per-user salt. Stored as pbkdf2$iter$salt_hex$hash_hex."""
    if salt is None: salt=secrets.token_bytes(16)
    iters=200_000
    h=hashlib.pbkdf2_hmac("sha256",pw.encode("utf-8"),salt,iters)
    return f"pbkdf2${iters}${salt.hex()}${h.hex()}"

def _verify_pw(pw:str,stored:str)->bool:
    if not stored: return False
    if stored.startswith("pbkdf2$"):
        try:
            _,iters,salt_hex,hash_hex=stored.split("$",3)
            h=hashlib.pbkdf2_hmac("sha256",pw.encode("utf-8"),bytes.fromhex(salt_hex),int(iters))
            return secrets.compare_digest(h.hex(),hash_hex)
        except Exception: return False
    # Legacy sha256 fallback (will be upgraded on next successful login)
    return secrets.compare_digest(_legacy_sha256(pw),stored)

def init_db():
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS production_records(
        id INTEGER PRIMARY KEY AUTOINCREMENT, record_date TEXT NOT NULL,
        brick_type TEXT NOT NULL, production_qty INTEGER DEFAULT 0,
        mix_count INTEGER DEFAULT 0, cement_tank1 INTEGER DEFAULT 0,
        cement_tank2 INTEGER DEFAULT 0, gravel INTEGER DEFAULT 0,
        fine_material INTEGER DEFAULT 0, notes TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS whatsapp_settings(
        id INTEGER PRIMARY KEY, phone_numbers TEXT DEFAULT '',
        send_hour INTEGER DEFAULT 17, send_minute INTEGER DEFAULT 0,
        auto_send INTEGER DEFAULT 0, last_sent TEXT DEFAULT '')""")
    c.execute("INSERT OR IGNORE INTO whatsapp_settings(id) VALUES(1)")
    # ── Auth table ──
    c.execute("""CREATE TABLE IF NOT EXISTS app_users(
        id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL, role TEXT DEFAULT 'user',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("SELECT COUNT(*) FROM app_users"); cnt=c.fetchone()[0]
    if cnt==0: c.execute("INSERT INTO app_users(username,password_hash,role) VALUES(?,?,?)",
                         ("admin",_hash_pw("admin"),"admin"))
    # ── Cement inventory table ──
    c.execute("""CREATE TABLE IF NOT EXISTS cement_inventory(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        record_date TEXT NOT NULL,
        operation TEXT NOT NULL,
        quantity REAL NOT NULL,
        supplier TEXT DEFAULT '',
        truck_number TEXT DEFAULT '',
        notes TEXT DEFAULT '',
        balance_after REAL DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.execute("""CREATE TABLE IF NOT EXISTS cement_settings(
        id INTEGER PRIMARY KEY,
        current_balance REAL DEFAULT 0,
        low_alert_threshold REAL DEFAULT 5000,
        unit TEXT DEFAULT 'كغ')""")
    c.execute("INSERT OR IGNORE INTO cement_settings(id) VALUES(1)")
    # ── Bot settings table ──
    c.execute("""CREATE TABLE IF NOT EXISTS bot_settings(
        id INTEGER PRIMARY KEY,
        phone_number_id TEXT DEFAULT '',
        access_token TEXT DEFAULT '',
        verify_token TEXT DEFAULT 'plc_bot_verify',
        webhook_port INTEGER DEFAULT 5000,
        bot_enabled INTEGER DEFAULT 0)""")
    c.execute("INSERT OR IGNORE INTO bot_settings(id) VALUES(1)")
    # ── Register Reset Settings ──
    c.execute("""CREATE TABLE IF NOT EXISTS register_reset_settings(
        id INTEGER PRIMARY KEY,
        auto_reset_enabled INTEGER DEFAULT 0,
        reset_hour INTEGER DEFAULT 0,
        reset_minute INTEGER DEFAULT 0,
        last_reset TEXT DEFAULT '')""")
    c.execute("INSERT OR IGNORE INTO register_reset_settings(id) VALUES(1)")
    # ── Register Reset Log ──
    c.execute("""CREATE TABLE IF NOT EXISTS register_reset_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        reset_date TEXT NOT NULL,
        reset_time TEXT NOT NULL,
        reset_type TEXT NOT NULL,
        cement_tank1 INTEGER DEFAULT 0,
        cement_tank2 INTEGER DEFAULT 0,
        fine_material INTEGER DEFAULT 0,
        gravel INTEGER DEFAULT 0,
        mix_count INTEGER DEFAULT 0,
        production_qty INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    # ── Production Archive Settings ──
    c.execute("""CREATE TABLE IF NOT EXISTS auto_save_settings(
        id INTEGER PRIMARY KEY,
        auto_save_enabled INTEGER DEFAULT 0,
        save_hour INTEGER DEFAULT 0,
        save_minute INTEGER DEFAULT 0,
        last_save TEXT DEFAULT '')""")
    c.execute("INSERT OR IGNORE INTO auto_save_settings(id) VALUES(1)")
    # ── Production Archive ──
    c.execute("""CREATE TABLE IF NOT EXISTS production_archive(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        archive_date TEXT NOT NULL,
        archive_time TEXT NOT NULL,
        archive_type TEXT NOT NULL,
        brick_type TEXT NOT NULL,
        production_qty INTEGER DEFAULT 0,
        mix_count INTEGER DEFAULT 0,
        cement_tank1 INTEGER DEFAULT 0,
        cement_tank2 INTEGER DEFAULT 0,
        gravel INTEGER DEFAULT 0,
        fine_material INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    # ── Login audit log ──
    c.execute("""CREATE TABLE IF NOT EXISTS login_audit(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        success INTEGER NOT NULL,
        ip TEXT DEFAULT '',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    # ── Operators ──
    c.execute("""CREATE TABLE IF NOT EXISTS operators(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        phone TEXT DEFAULT '',
        active INTEGER DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    # ── Alerts log ──
    c.execute("""CREATE TABLE IF NOT EXISTS alerts_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_type TEXT NOT NULL,
        severity TEXT DEFAULT 'info',
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        acknowledged INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    # ── App settings (key/value, used for LLM config, theme, etc.) ──
    c.execute("""CREATE TABLE IF NOT EXISTS app_settings(
        key TEXT PRIMARY KEY,
        value TEXT DEFAULT '',
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    # ── Add shift/operator columns to production_records (idempotent) ──
    def _add_col(table,col,decl):
        try: c.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")
        except sqlite3.OperationalError: pass
    _add_col("production_records","shift","TEXT DEFAULT ''")
    _add_col("production_records","operator","TEXT DEFAULT ''")
    conn.commit(); conn.close()

def save_record(d):
    with db_conn() as conn:
        c=conn.cursor()
        c.execute("""INSERT INTO production_records(record_date,brick_type,production_qty,mix_count,
            cement_tank1,cement_tank2,gravel,fine_material,notes,shift,operator)
            VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
            (d["record_date"],d["brick_type"],d["production_qty"],d["mix_count"],
             d["cement_tank1"],d["cement_tank2"],d["gravel"],d["fine_material"],
             d.get("notes",""),d.get("shift",""),d.get("operator","")))
        rid=c.lastrowid
    return rid

def fetch_records(f=None):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    q="SELECT * FROM production_records WHERE 1=1"; p=[]
    if f:
        if f.get("date_from"): q+=" AND record_date>=?"; p.append(f["date_from"])
        if f.get("date_to"):   q+=" AND record_date<=?"; p.append(f["date_to"])
        if f.get("brick_type") and f["brick_type"]!="الكل": q+=" AND brick_type=?"; p.append(f["brick_type"])
    q+=" ORDER BY record_date DESC,id DESC"; c.execute(q,p); rows=c.fetchall(); conn.close(); return rows

def fetch_today_summary():
    return fetch_records({"date_from":date.today().strftime("%Y-%m-%d"),"date_to":date.today().strftime("%Y-%m-%d")})

def delete_record(rid):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("DELETE FROM production_records WHERE id=?",(rid,)); conn.commit(); conn.close()

def fetch_daily_totals(date_from,date_to):
    """Returns list of (date, total_prod, total_mix, t1, t2, gravel, fine) per day"""
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("""SELECT record_date,SUM(production_qty),SUM(mix_count),SUM(cement_tank1),
        SUM(cement_tank2),SUM(gravel),SUM(fine_material)
        FROM production_records WHERE record_date>=? AND record_date<=?
        GROUP BY record_date ORDER BY record_date""", (date_from,date_to))
    rows=c.fetchall(); conn.close(); return rows

def load_wa_settings():
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("SELECT phone_numbers,send_hour,send_minute,auto_send,last_sent FROM whatsapp_settings WHERE id=1")
    r=c.fetchone(); conn.close()
    return {"phones":r[0],"send_hour":r[1],"send_minute":r[2],"auto_send":bool(r[3]),"last_sent":r[4]} if r else \
           {"phones":"","send_hour":17,"send_minute":0,"auto_send":False,"last_sent":""}

def save_wa_settings(phones,hour,minute,auto):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("UPDATE whatsapp_settings SET phone_numbers=?,send_hour=?,send_minute=?,auto_send=? WHERE id=1",
              (phones,hour,minute,int(auto))); conn.commit(); conn.close()

def mark_wa_sent(today):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("UPDATE whatsapp_settings SET last_sent=? WHERE id=1",(today,)); conn.commit(); conn.close()

# ── Auth helpers ──────────────────────────────────────────────────────────────
LOGIN_LOCKOUT_MAX=5      # failed attempts
LOGIN_LOCKOUT_WINDOW=600 # seconds

def log_login_attempt(username,success):
    try:
        with db_conn() as conn:
            conn.execute("INSERT INTO login_audit(username,success) VALUES(?,?)",(username,int(success)))
    except Exception as e:
        LOG.warning(f"login audit failed: {e}")

def is_locked_out(username):
    """Lock account after N failed attempts in the past window."""
    try:
        with db_conn() as conn:
            c=conn.cursor()
            c.execute("""SELECT COUNT(*) FROM login_audit
                         WHERE username=? AND success=0
                         AND datetime(created_at) >= datetime('now','-'||?||' seconds')""",
                         (username,LOGIN_LOCKOUT_WINDOW))
            n=c.fetchone()[0]
        return n>=LOGIN_LOCKOUT_MAX
    except Exception: return False

def verify_login(username,password):
    if is_locked_out(username):
        LOG.warning(f"Login locked out for user={username}")
        log_login_attempt(username,False)
        return None
    with db_conn() as conn:
        c=conn.cursor()
        c.execute("SELECT password_hash,role FROM app_users WHERE username=?",(username,))
        row=c.fetchone()
        if row and _verify_pw(password,row[0]):
            # Auto-upgrade legacy sha256 hashes to pbkdf2
            if not row[0].startswith("pbkdf2$"):
                c.execute("UPDATE app_users SET password_hash=? WHERE username=?",
                          (_hash_pw(password),username))
                LOG.info(f"Upgraded password hash for user={username}")
            log_login_attempt(username,True)
            return row[1]
    log_login_attempt(username,False)
    return None

def change_password(username,old_pw,new_pw):
    with db_conn() as conn:
        c=conn.cursor()
        c.execute("SELECT password_hash FROM app_users WHERE username=?",(username,))
        row=c.fetchone()
        if not row or not _verify_pw(old_pw,row[0]): return False
        c.execute("UPDATE app_users SET password_hash=? WHERE username=?",(_hash_pw(new_pw),username))
    return True

def add_user(username,password,role="user"):
    try:
        with db_conn() as conn:
            conn.execute("INSERT INTO app_users(username,password_hash,role) VALUES(?,?,?)",
                         (username,_hash_pw(password),role))
        return True
    except sqlite3.IntegrityError:
        return False

def delete_user(username):
    with db_conn() as conn:
        conn.execute("DELETE FROM app_users WHERE username=? AND role!='admin'",(username,))

def list_users():
    with db_conn() as conn:
        c=conn.cursor()
        c.execute("SELECT username,role,created_at FROM app_users ORDER BY id")
        return c.fetchall()

# ── Cement inventory helpers ──────────────────────────────────────────────────
def get_cement_balance():
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("SELECT current_balance,low_alert_threshold,unit FROM cement_settings WHERE id=1")
    r=c.fetchone(); conn.close()
    return {"balance":r[0],"threshold":r[1],"unit":r[2]} if r else {"balance":0,"threshold":5000,"unit":"كغ"}

def update_cement_balance(new_balance):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("UPDATE cement_settings SET current_balance=? WHERE id=1",(new_balance,)); conn.commit(); conn.close()

def update_cement_settings(threshold,unit):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("UPDATE cement_settings SET low_alert_threshold=?,unit=? WHERE id=1",(threshold,unit)); conn.commit(); conn.close()

def add_cement_record(record_date,operation,quantity,supplier,truck,notes):
    info=get_cement_balance(); bal=info["balance"]
    if operation=="incoming": bal+=quantity
    else: bal-=quantity
    if bal<0: bal=0
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("INSERT INTO cement_inventory(record_date,operation,quantity,supplier,truck_number,notes,balance_after) VALUES(?,?,?,?,?,?,?)",
             (record_date,operation,quantity,supplier,truck,notes,bal))
    conn.commit(); conn.close()
    update_cement_balance(bal)
    return bal

def fetch_cement_records(f=None):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    q="SELECT * FROM cement_inventory WHERE 1=1"; p=[]
    if f:
        if f.get("date_from"): q+=" AND record_date>=?"; p.append(f["date_from"])
        if f.get("date_to"): q+=" AND record_date<=?"; p.append(f["date_to"])
        if f.get("operation") and f["operation"]!="الكل": q+=" AND operation=?"; p.append(f["operation"])
    q+=" ORDER BY record_date DESC,id DESC"; c.execute(q,p); rows=c.fetchall(); conn.close(); return rows

def delete_cement_record(rid):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("DELETE FROM cement_inventory WHERE id=?",(rid,)); conn.commit(); conn.close()
    # Recalculate balance from scratch
    c2=sqlite3.connect(DB_PATH).cursor()
    c2.execute("SELECT operation,quantity FROM cement_inventory ORDER BY id")
    bal=0
    for op,qty in c2.fetchall():
        if op=="incoming": bal+=qty
        else: bal-=qty
    c2.connection.close()
    update_cement_balance(max(bal,0))

# ── Reset Register Functions ──
def load_register_reset_settings():
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("SELECT auto_reset_enabled,reset_hour,reset_minute,last_reset FROM register_reset_settings WHERE id=1")
    r=c.fetchone(); conn.close()
    return {"auto_enabled":bool(r[0]),"reset_hour":r[1],"reset_minute":r[2],"last_reset":r[3]} if r else \
           {"auto_enabled":False,"reset_hour":0,"reset_minute":0,"last_reset":""}

def save_register_reset_settings(auto_enabled,hour,minute):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("UPDATE register_reset_settings SET auto_reset_enabled=?,reset_hour=?,reset_minute=? WHERE id=1",
              (int(auto_enabled),hour,minute)); conn.commit(); conn.close()

def log_register_reset(cement_tank1,cement_tank2,fine_material,gravel,mix_count,production_qty,reset_type="manual"):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    now=datetime.now()
    c.execute("""INSERT INTO register_reset_log(reset_date,reset_time,reset_type,cement_tank1,cement_tank2,fine_material,gravel,mix_count,production_qty)
                 VALUES(?,?,?,?,?,?,?,?,?)""",
              (now.strftime("%Y-%m-%d"),now.strftime("%H:%M:%S"),reset_type,cement_tank1,cement_tank2,fine_material,gravel,mix_count,production_qty))
    conn.commit(); conn.close()

# ── Archive Production Functions ──
def load_auto_save_settings():
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("SELECT auto_save_enabled,save_hour,save_minute,last_save FROM auto_save_settings WHERE id=1")
    r=c.fetchone(); conn.close()
    return {"auto_enabled":bool(r[0]),"save_hour":r[1],"save_minute":r[2],"last_save":r[3]} if r else \
           {"auto_enabled":False,"save_hour":0,"save_minute":0,"last_save":""}

def save_auto_save_settings(auto_enabled,hour,minute):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("UPDATE auto_save_settings SET auto_save_enabled=?,save_hour=?,save_minute=? WHERE id=1",
              (int(auto_enabled),hour,minute)); conn.commit(); conn.close()

def archive_production(brick_type,production_qty,mix_count,cement_tank1,cement_tank2,gravel,fine_material,save_type="manual"):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    now=datetime.now()
    c.execute("""INSERT INTO production_archive(archive_date,archive_time,archive_type,brick_type,production_qty,mix_count,cement_tank1,cement_tank2,gravel,fine_material)
                 VALUES(?,?,?,?,?,?,?,?,?,?)""",
              (now.strftime("%Y-%m-%d"),now.strftime("%H:%M:%S"),save_type,brick_type,production_qty,mix_count,cement_tank1,cement_tank2,gravel,fine_material))
    conn.commit(); conn.close()

def build_daily_message(rows):
    today=date.today().strftime("%Y-%m-%d")
    if not rows: return f"📊 *تقرير الإنتاج اليومي*\n📅 التاريخ: {today}\n\n⚠️ لا توجد بيانات."
    tp=sum(r[3] for r in rows); tm=sum(r[4] for r in rows)
    tt1=sum(r[5] for r in rows); tt2=sum(r[6] for r in rows)
    tg=sum(r[7] for r in rows); tf=sum(r[8] for r in rows)
    bt=", ".join(set(r[2] for r in rows))
    return (f"🏭 *تقرير الإنتاج اليومي*\n━━━━━━━━━━━━━━━━━━━━\n📅 {today}\n🧱 {bt}\n\n"
            f"📦 *الإنتاج:* {tp:,}\n🔢 *الخلطات:* {tm:,}\n\n"
            f"🏗 *خزان ١:* {tt1:,}\n🏗 *خزان ٢:* {tt2:,}\n"
            f"⛰ *صرار:* {tg:,}\n🌾 *ناعمة:* {tf:,}\n━━━━━━━━━━━━━━━━━━━━\n✅ PLC Monitor")

# ══ App Settings (key/value store for LLM config, theme, etc.) ═══════════════
def get_setting(key,default=""):
    try:
        with db_conn() as conn:
            c=conn.cursor()
            c.execute("SELECT value FROM app_settings WHERE key=?",(key,))
            r=c.fetchone()
        return r[0] if r else default
    except Exception: return default

def set_setting(key,value):
    with db_conn() as conn:
        conn.execute("""INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,CURRENT_TIMESTAMP)
                        ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=CURRENT_TIMESTAMP""",
                     (key,value))

def get_setting_secret(key):
    return dec_secret(get_setting(key,""))

def set_setting_secret(key,plain):
    set_setting(key,enc_secret(plain))

# ══ Operators ════════════════════════════════════════════════════════════════
def list_operators(active_only=True):
    with db_conn() as conn:
        c=conn.cursor()
        q="SELECT id,name,phone,active FROM operators"
        if active_only: q+=" WHERE active=1"
        q+=" ORDER BY name"
        c.execute(q); return c.fetchall()

def add_operator(name,phone=""):
    try:
        with db_conn() as conn:
            conn.execute("INSERT INTO operators(name,phone) VALUES(?,?)",(name,phone))
        return True
    except sqlite3.IntegrityError: return False

def set_operator_active(name,active):
    with db_conn() as conn:
        conn.execute("UPDATE operators SET active=? WHERE name=?",(int(active),name))

# ══ Shifts ═══════════════════════════════════════════════════════════════════
SHIFTS=[
    ("صباحية",6,14),
    ("مسائية",14,22),
    ("ليلية",22,6),
]
def current_shift(now=None):
    if now is None: now=datetime.now()
    h=now.hour
    for name,s,e in SHIFTS:
        if s<e:
            if s<=h<e: return name
        else:  # wraps midnight
            if h>=s or h<e: return name
    return SHIFTS[0][0]

def fetch_shift_totals(date_from,date_to):
    """Returns list of (shift, total_prod, total_mix, records)"""
    with db_conn() as conn:
        c=conn.cursor()
        c.execute("""SELECT COALESCE(NULLIF(shift,''),'غير محدد') AS sh,
            SUM(production_qty),SUM(mix_count),COUNT(*)
            FROM production_records WHERE record_date>=? AND record_date<=?
            GROUP BY sh ORDER BY SUM(production_qty) DESC""",(date_from,date_to))
        return c.fetchall()

def fetch_operator_totals(date_from,date_to):
    with db_conn() as conn:
        c=conn.cursor()
        c.execute("""SELECT COALESCE(NULLIF(operator,''),'غير محدد') AS op,
            SUM(production_qty),SUM(mix_count),COUNT(*)
            FROM production_records WHERE record_date>=? AND record_date<=?
            GROUP BY op ORDER BY SUM(production_qty) DESC""",(date_from,date_to))
        return c.fetchall()

# ══ Backups ══════════════════════════════════════════════════════════════════
def make_backup(keep=14):
    """Create a timestamped copy of production.db. Keeps most recent `keep` files."""
    try:
        if not os.path.exists(DB_PATH): return None
        stamp=datetime.now().strftime("%Y%m%d_%H%M%S")
        dst=os.path.join(BACKUP_DIR,f"production_{stamp}.db")
        # Use SQLite online backup API for consistency
        src=sqlite3.connect(DB_PATH); dst_conn=sqlite3.connect(dst)
        with dst_conn: src.backup(dst_conn)
        src.close(); dst_conn.close()
        # Prune old
        files=sorted(glob.glob(os.path.join(BACKUP_DIR,"production_*.db")))
        for f in files[:-keep]:
            try: os.remove(f)
            except Exception: pass
        LOG.info(f"Backup created: {dst}")
        return dst
    except Exception as e:
        LOG.error(f"Backup failed: {e}")
        return None

def list_backups():
    return sorted(glob.glob(os.path.join(BACKUP_DIR,"production_*.db")),reverse=True)

def restore_backup(path):
    """Restore production.db from a backup file. Returns True on success."""
    try:
        # Safety copy of current DB first
        pre=os.path.join(BACKUP_DIR,f"pre_restore_{datetime.now().strftime('%Y%m%d_%H%M%S')}.db")
        if os.path.exists(DB_PATH): shutil.copy2(DB_PATH,pre)
        shutil.copy2(path,DB_PATH)
        LOG.info(f"Restored from {path} (prev saved as {pre})")
        return True
    except Exception as e:
        LOG.error(f"Restore failed: {e}"); return False

# ══ Alerts Engine ════════════════════════════════════════════════════════════
def log_alert(alert_type,title,message,severity="warn"):
    try:
        with db_conn() as conn:
            conn.execute("INSERT INTO alerts_log(alert_type,severity,title,message) VALUES(?,?,?,?)",
                         (alert_type,severity,title,message))
        LOG.info(f"ALERT [{severity}] {alert_type}: {title}")
    except Exception as e:
        LOG.warning(f"log_alert failed: {e}")

def fetch_alerts(limit=50,only_unack=False):
    with db_conn() as conn:
        c=conn.cursor()
        q="SELECT id,alert_type,severity,title,message,acknowledged,created_at FROM alerts_log"
        if only_unack: q+=" WHERE acknowledged=0"
        q+=" ORDER BY id DESC LIMIT ?"
        c.execute(q,(limit,))
        return c.fetchall()

def ack_alert(aid):
    with db_conn() as conn:
        conn.execute("UPDATE alerts_log SET acknowledged=1 WHERE id=?",(aid,))

def ack_all_alerts():
    with db_conn() as conn:
        conn.execute("UPDATE alerts_log SET acknowledged=1 WHERE acknowledged=0")

class AlertEngine:
    """Evaluates rules against current DB state and emits alerts (dedup within 2h)."""
    DEDUP_MINUTES=120
    def __init__(self): self._last={}
    def _emit(self,atype,title,msg,severity="warn"):
        k=(atype,title)
        now=time.time()
        if k in self._last and (now-self._last[k])<self.DEDUP_MINUTES*60: return
        self._last[k]=now
        log_alert(atype,title,msg,severity)
    def evaluate(self):
        """Run all checks. Safe to call periodically."""
        try: self._check_cement_low()
        except Exception as e: LOG.warning(f"alert cement_low failed: {e}")
        try: self._check_cement_forecast()
        except Exception as e: LOG.warning(f"alert cement_forecast failed: {e}")
        try: self._check_production_drop()
        except Exception as e: LOG.warning(f"alert production_drop failed: {e}")
    def _check_cement_low(self):
        info=get_cement_balance()
        if info["balance"]<info["threshold"]:
            self._emit("cement_low","مخزون الأسمنت منخفض",
                f"الرصيد {info['balance']:,.0f} {info['unit']} أقل من الحد {info['threshold']:,.0f}",
                severity="danger")
    def _check_cement_forecast(self):
        days=Forecast.days_until_cement_empty()
        if days is not None and days<=3:
            info=get_cement_balance()
            self._emit("cement_forecast",f"الأسمنت يكفي ~{days} يوم فقط",
                f"حسب متوسط الاستهلاك، الرصيد الحالي ({info['balance']:,.0f} {info['unit']}) يكفي تقريباً {days} يوم.",
                severity="warn")
    def _check_production_drop(self):
        today=date.today()
        ystr=(today-timedelta(days=1)).strftime("%Y-%m-%d")
        start=(today-timedelta(days=8)).strftime("%Y-%m-%d")
        end=(today-timedelta(days=1)).strftime("%Y-%m-%d")
        rows=fetch_daily_totals(start,end)
        if len(rows)<3: return
        vals=[r[1] or 0 for r in rows if r[0]!=ystr]
        if not vals: return
        avg=sum(vals)/len(vals)
        y_rows=fetch_records({"date_from":ystr,"date_to":ystr})
        y_total=sum(r[3] for r in y_rows)
        if avg>0 and y_total<avg*0.6:
            self._emit("prod_drop","انخفاض ملحوظ في الإنتاج",
                f"إنتاج {ystr}: {y_total:,} قطعة ≈ {y_total/avg*100:.0f}% من متوسط الأسبوع ({avg:,.0f}).",
                severity="warn")

# ══ Forecasting ══════════════════════════════════════════════════════════════
class Forecast:
    @staticmethod
    def avg_daily_cement_consumption(days=7):
        """Avg daily outgoing cement across last `days` days from cement_inventory."""
        start=(date.today()-timedelta(days=days-1)).strftime("%Y-%m-%d")
        with db_conn() as conn:
            c=conn.cursor()
            c.execute("""SELECT record_date,SUM(quantity) FROM cement_inventory
                         WHERE operation='outgoing' AND record_date>=?
                         GROUP BY record_date""",(start,))
            rows=c.fetchall()
        if not rows: return 0.0
        total=sum(r[1] or 0 for r in rows)
        return total/days
    @staticmethod
    def days_until_cement_empty():
        avg=Forecast.avg_daily_cement_consumption(7)
        if avg<=0: return None
        bal=get_cement_balance()["balance"]
        if bal<=0: return 0
        return int(bal/avg)
    @staticmethod
    def today_projection():
        """Return (total_today, rate_per_hour, projected_end_of_day) based on saved records for today.

        Rate is computed against actual elapsed production time — the earliest ``created_at``
        of today's records — instead of hours since midnight, so early-shift rates are not
        artificially diluted. Projection extrapolates the remaining hours of an assumed
        18h active day and never reports a value below what's already produced.
        """
        rows=fetch_today_summary()
        now=datetime.now()
        total_today=sum((r[3] or 0) for r in rows)
        mid=datetime.combine(now.date(),datetime.min.time())
        elapsed_midnight=(now-mid).total_seconds()/3600.0
        # Prefer earliest saved record's created_at as production start
        start=None
        for r in rows:
            ts=r[10] if len(r)>10 else None
            if not ts: continue
            try:
                d=datetime.fromisoformat(str(ts).replace("T"," "))
            except Exception:
                try: d=datetime.strptime(str(ts)[:19],"%Y-%m-%d %H:%M:%S")
                except Exception: continue
            if d.date()==now.date() and (start is None or d<start): start=d
        if start is not None:
            elapsed_h=max((now-start).total_seconds()/3600.0,0.1)
        else:
            elapsed_h=max(elapsed_midnight,0.1)
        rate_per_h=(total_today/elapsed_h) if elapsed_h>0 else 0.0
        day_length=18
        remaining=max(0.0,day_length-elapsed_midnight)
        projected=int(total_today+rate_per_h*remaining)
        return total_today,rate_per_h,projected

# ══ Toast notifications ══════════════════════════════════════════════════════
class Toast:
    """Non-blocking floating notification on the bottom-right of parent."""
    _stack=[]
    COLORS={"info":"#1F6FEB","success":"#3FB950","warn":"#D29922","danger":"#F85149"}
    def __init__(self,parent,message,severity="info",duration=3500):
        self.parent=parent
        self.win=tk.Toplevel(parent); self.win.overrideredirect(True)
        self.win.attributes("-topmost",True)
        try: self.win.attributes("-alpha",0.95)
        except Exception: pass
        bg=self.COLORS.get(severity,self.COLORS["info"])
        frm=tk.Frame(self.win,bg=bg,padx=14,pady=10); frm.pack()
        tk.Label(frm,text=message,bg=bg,fg="#FFFFFF",
                 font=("Tahoma",10,"bold"),justify="right",anchor="e",wraplength=360).pack()
        self._place(); Toast._stack.append(self)
        self.win.after(duration,self.close)
        self.win.bind("<Button-1>",lambda e: self.close())
    def _place(self):
        self.parent.update_idletasks()
        self.win.update_idletasks()
        w=self.win.winfo_width(); h=self.win.winfo_height()
        px=self.parent.winfo_rootx(); py=self.parent.winfo_rooty()
        pw=self.parent.winfo_width(); ph=self.parent.winfo_height()
        offset=sum(t.win.winfo_height()+10 for t in Toast._stack if t.win.winfo_exists())
        x=px+pw-w-20; y=py+ph-h-30-offset
        self.win.geometry(f"+{max(x,0)}+{max(y,0)}")
    def close(self):
        try:
            if self in Toast._stack: Toast._stack.remove(self)
            if self.win.winfo_exists(): self.win.destroy()
        except Exception: pass

def toast(parent,msg,severity="info",duration=3500):
    try: Toast(parent,msg,severity,duration)
    except Exception as e: LOG.warning(f"toast failed: {e}")

# ══ Splash Screen ════════════════════════════════════════════════════════════
class Splash(tk.Toplevel):
    def __init__(self,master=None):
        super().__init__(master)
        self.overrideredirect(True); self.configure(bg="#0D1117")
        w,h=460,220
        sw,sh=self.winfo_screenwidth(),self.winfo_screenheight()
        self.geometry(f"{w}x{h}+{(sw-w)//2}+{(sh-h)//2}")
        tk.Label(self,text="⚙  نظام مراقبة الإنتاج",font=("Tahoma",18,"bold"),
                 bg="#0D1117",fg="#F0A500").pack(pady=(40,8))
        tk.Label(self,text="Delta PLC  ·  Production Monitor",
                 font=("Tahoma",10),bg="#0D1117",fg="#8B949E").pack()
        self.status_var=tk.StringVar(value="جارٍ التهيئة...")
        tk.Label(self,textvariable=self.status_var,font=("Tahoma",10),
                 bg="#0D1117",fg="#E6EDF3").pack(pady=(24,6))
        self.pb=ttk.Progressbar(self,mode="indeterminate",length=360); self.pb.pack()
        self.pb.start(12)
        self.update_idletasks()
    def set_status(self,text):
        try: self.status_var.set(text); self.update_idletasks()
        except Exception: pass
    def finish(self):
        try: self.pb.stop(); self.destroy()
        except Exception: pass

# ══ LLM Agent (optional) ═════════════════════════════════════════════════════
class LLMAgent:
    """
    Unified client for chat-style LLMs. Configured via app_settings:
      llm_provider   : openai | anthropic | gemini | ollama
      llm_model      : provider-specific model name
      llm_api_key    : secret (encrypted)
      llm_base_url   : optional override (OpenAI-compatible / Ollama)
    Falls back silently to SmartAgent when unconfigured or on error.
    """
    SYSTEM_PROMPT=(
        "أنت مساعد عربي ذكي لمصنع بلوك يتحدث بلهجة مهنية مهذبة. "
        "لديك أدوات لاستعلام قاعدة بيانات الإنتاج. استخدم البيانات المزوّدة في السياق "
        "للإجابة بإيجاز ودقة مع أرقام، وقدّم جدولة نقطية عند الحاجة. "
        "إذا لم تكن البيانات كافية أو لم تفهم الطلب، اطلب توضيحاً."
    )
    def __init__(self,fallback=None):
        self.fallback=fallback or SmartAgent()
    @property
    def provider(self): return get_setting("llm_provider","")
    @property
    def model(self): return get_setting("llm_model","")
    @property
    def api_key(self): return get_setting_secret("llm_api_key")
    @property
    def base_url(self): return get_setting("llm_base_url","")
    def is_configured(self):
        p=self.provider
        if not p: return False
        if p=="ollama": return True  # local, no key required
        return bool(self.api_key)
    def _build_context(self):
        """Produce a compact snapshot of DB state to feed the model."""
        try:
            today=date.today().strftime("%Y-%m-%d")
            rows=fetch_today_summary()
            tp=sum(r[3] for r in rows); tm=sum(r[4] for r in rows)
            bal=get_cement_balance()
            days_left=Forecast.days_until_cement_empty()
            week=fetch_daily_totals((date.today()-timedelta(days=6)).strftime("%Y-%m-%d"),today)
            ctx={
                "today":today,
                "today_production":tp,"today_mixes":tm,"today_records":len(rows),
                "cement":{"balance":bal["balance"],"unit":bal["unit"],"threshold":bal["threshold"],
                          "days_left_estimated":days_left},
                "last_7_days":[{"date":r[0],"production":r[1] or 0,"mixes":r[2] or 0} for r in week],
                "shifts_today":[{"shift":s,"production":p,"mixes":m,"records":n}
                                for s,p,m,n in fetch_shift_totals(today,today)],
            }
            return json.dumps(ctx,ensure_ascii=False)
        except Exception as e:
            LOG.warning(f"ctx build failed: {e}"); return "{}"
    def process(self,message):
        if not self.is_configured() or not REQUESTS_OK:
            return self.fallback.process(message)
        try:
            return self._call(message)
        except Exception as e:
            LOG.warning(f"LLM call failed: {e}")
            return self.fallback.process(message)+f"\n\n⚠️ (فشل الاتصال بـ LLM: {e})"
    def _call(self,message):
        sys=self.SYSTEM_PROMPT+"\n\nسياق النظام الحالي (JSON):\n"+self._build_context()
        p=self.provider; model=self.model
        if p=="openai": return self._call_openai(sys,message,model)
        if p=="anthropic": return self._call_anthropic(sys,message,model)
        if p=="gemini": return self._call_gemini(sys,message,model)
        if p=="ollama": return self._call_ollama(sys,message,model)
        return self.fallback.process(message)
    def _call_openai(self,sys,msg,model):
        url=(self.base_url or "https://api.openai.com/v1").rstrip("/")+"/chat/completions"
        headers={"Authorization":f"Bearer {self.api_key}","Content-Type":"application/json"}
        data={"model":model or "gpt-4o-mini",
              "messages":[{"role":"system","content":sys},{"role":"user","content":msg}],
              "temperature":0.2}
        r=requests.post(url,headers=headers,json=data,timeout=40); r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"].strip()
    def _call_anthropic(self,sys,msg,model):
        url=(self.base_url or "https://api.anthropic.com/v1").rstrip("/")+"/messages"
        headers={"x-api-key":self.api_key,"anthropic-version":"2023-06-01","Content-Type":"application/json"}
        data={"model":model or "claude-3-5-sonnet-latest","max_tokens":1024,"system":sys,
              "messages":[{"role":"user","content":msg}]}
        r=requests.post(url,headers=headers,json=data,timeout=40); r.raise_for_status()
        j=r.json()
        # Anthropic returns {"content":[{"type":"text","text":"..."}]}
        parts=j.get("content",[])
        return "".join(p.get("text","") for p in parts if p.get("type")=="text").strip()
    def _call_gemini(self,sys,msg,model):
        mdl=model or "gemini-1.5-flash"
        url=f"https://generativelanguage.googleapis.com/v1beta/models/{mdl}:generateContent?key={self.api_key}"
        data={"system_instruction":{"parts":[{"text":sys}]},
              "contents":[{"role":"user","parts":[{"text":msg}]}]}
        r=requests.post(url,json=data,timeout=40); r.raise_for_status()
        j=r.json()
        cands=j.get("candidates",[])
        if not cands: return ""
        parts=cands[0].get("content",{}).get("parts",[])
        return "".join(p.get("text","") for p in parts).strip()
    def _call_ollama(self,sys,msg,model):
        url=(self.base_url or "http://localhost:11434").rstrip("/")+"/api/chat"
        data={"model":model or "llama3","stream":False,
              "messages":[{"role":"system","content":sys},{"role":"user","content":msg}]}
        r=requests.post(url,json=data,timeout=60); r.raise_for_status()
        return r.json().get("message",{}).get("content","").strip()

# ── Smart Agent ──────────────────────────────────────────────────────────────
class SmartAgent:
    """Smart Arabic-speaking agent for production report queries"""
    def process(self,message):
        msg=message.strip()
        if not msg: return self._help()
        # Date range: "من YYYY-MM-DD إلى YYYY-MM-DD"
        rng=re.search(r'(\d{4}-\d{2}-\d{2})\s*(?:إلى|الى|حتى|-)\s*(\d{4}-\d{2}-\d{2})',msg)
        if rng: return self._report_range(rng.group(1),rng.group(2))
        # Single date
        dm=re.search(r'(\d{4}-\d{2}-\d{2})',msg)
        if dm: return self._report_date(dm.group(1))
        # Keywords
        if self._m(msg,["تقرير اليوم","تقرير يومي","انتاج اليوم","إنتاج اليوم","ملخص اليوم","يومي"]): return self._report_today()
        if self._m(msg,["تقرير أمس","تقرير البارحة","انتاج أمس","إنتاج أمس","أمس","البارحة"]): return self._report_yesterday()
        if self._m(msg,["تقرير أسبوعي","تقرير الأسبوع","انتاج الأسبوع","ملخص أسبوعي","أسبوعي","الأسبوع","اسبوعي","اسبوع"]): return self._report_week()
        if self._m(msg,["تقرير شهري","تقرير الشهر","انتاج الشهر","ملخص شهري","شهري","الشهر"]): return self._report_month()
        if self._m(msg,["رصيد الأسمنت","مخزون الأسمنت","مخزون","أسمنت","الأسمنت","اسمنت","cement","رصيد الاسمنت","مخزون الاسمنت"]): return self._cement_status()
        if self._m(msg,["مساعدة","أوامر","help","ماذا تستطيع","المساعدة","كيف","مرحبا","أهلا","هلا","السلام"]): return self._help()
        return self._not_understood(msg)
    def _m(self,msg,patterns):
        for p in patterns:
            if p in msg: return True
        return False
    def _report_today(self): return self._report_date(date.today().strftime("%Y-%m-%d"))
    def _report_yesterday(self): return self._report_date((date.today()-timedelta(days=1)).strftime("%Y-%m-%d"))
    def _report_date(self,d):
        rows=fetch_records({"date_from":d,"date_to":d})
        if not rows: return f"📊 تقرير التاريخ: {d}\n\n⚠️ لا توجد سجلات إنتاج لهذا التاريخ."
        tp=sum(r[3] for r in rows); tm=sum(r[4] for r in rows)
        tt1=sum(r[5] for r in rows); tt2=sum(r[6] for r in rows)
        tg=sum(r[7] for r in rows); tf=sum(r[8] for r in rows)
        bt=", ".join(set(r[2] for r in rows))
        return (f"📊 تقرير الإنتاج — {d}\n━━━━━━━━━━━━━━━━━━━━\n"
                f"🧱 أنواع الطوب: {bt}\n📦 الإنتاج الكلي: {tp:,}\n🔢 عدد الخلطات: {tm:,}\n"
                f"🏗 خزان أسمنت ١: {tt1:,}\n🏗 خزان أسمنت ٢: {tt2:,}\n"
                f"⛰ الصرار: {tg:,}\n🌾 الناعمة: {tf:,}\n📝 عدد السجلات: {len(rows)}\n━━━━━━━━━━━━━━━━━━━━")
    def _report_range(self,d1,d2):
        rows=fetch_records({"date_from":d1,"date_to":d2})
        if not rows: return f"📊 تقرير من {d1} إلى {d2}\n\n⚠️ لا توجد سجلات."
        tp=sum(r[3] for r in rows); tm=sum(r[4] for r in rows)
        tt1=sum(r[5] for r in rows); tt2=sum(r[6] for r in rows)
        tg=sum(r[7] for r in rows); tf=sum(r[8] for r in rows)
        days=len(set(r[1] for r in rows))
        return (f"📊 تقرير من {d1} إلى {d2}\n━━━━━━━━━━━━━━━━━━━━\n"
                f"📦 الإنتاج الكلي: {tp:,}\n🔢 عدد الخلطات: {tm:,}\n"
                f"🏗 خزان أسمنت ١: {tt1:,}\n🏗 خزان أسمنت ٢: {tt2:,}\n"
                f"⛰ الصرار: {tg:,}\n🌾 الناعمة: {tf:,}\n"
                f"📝 عدد السجلات: {len(rows)}\n📅 عدد الأيام: {days}\n━━━━━━━━━━━━━━━━━━━━")
    def _report_week(self):
        t=date.today(); ws=(t-timedelta(days=t.weekday())).strftime("%Y-%m-%d")
        return self._report_range(ws,t.strftime("%Y-%m-%d"))
    def _report_month(self):
        t=date.today(); ms=t.replace(day=1).strftime("%Y-%m-%d")
        return self._report_range(ms,t.strftime("%Y-%m-%d"))
    def _cement_status(self):
        info=get_cement_balance(); bal=info["balance"]; unit=info["unit"]; thresh=info["threshold"]
        status="🟢 مستوى آمن" if bal>=thresh else "🔴 مستوى منخفض — يحتاج تعبئة!"
        recent=fetch_cement_records()[:5]; movements=""
        for r in recent:
            op_text="📥 وارد" if r[2]=="incoming" else "📤 صادر"
            movements+=f"\n  {r[1]} | {op_text} | {r[3]:,.0f} {unit}"
        if not movements: movements="\n  لا توجد حركات مسجلة"
        return (f"🏗 حالة مخزون الأسمنت\n━━━━━━━━━━━━━━━━━━━━\n"
                f"💰 الرصيد الحالي: {bal:,.0f} {unit}\n⚠️ حد التنبيه: {thresh:,.0f} {unit}\n"
                f"📊 الحالة: {status}\n\n📋 آخر الحركات:{movements}\n━━━━━━━━━━━━━━━━━━━━")
    def _help(self):
        return ("🤖 مرحباً! أنا المساعد الذكي لنظام الإنتاج.\n━━━━━━━━━━━━━━━━━━━━\n"
                "يمكنك طلب:\n\n📊 التقارير:\n"
                "  • تقرير اليوم\n  • تقرير أمس\n  • تقرير أسبوعي\n  • تقرير شهري\n"
                "  • تقرير 2024-01-15\n  • تقرير من 2024-01-01 إلى 2024-01-31\n\n"
                "🏗 المخزون:\n  • رصيد الأسمنت\n  • مخزون\n\n"
                "💡 اكتب طلبك وسأساعدك!\n━━━━━━━━━━━━━━━━━━━━")
    def _not_understood(self,msg):
        return f"🤔 لم أفهم طلبك: \"{msg}\"\n\nاكتب \"مساعدة\" لعرض الأوامر المتاحة."

# ── WhatsApp Cloud API Bot helpers ───────────────────────────────────────────
def load_bot_settings():
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("SELECT phone_number_id,access_token,verify_token,webhook_port,bot_enabled FROM bot_settings WHERE id=1")
    r=c.fetchone(); conn.close()
    if r: return {"phone_number_id":r[0],"access_token":r[1],"verify_token":r[2],"webhook_port":r[3],"bot_enabled":bool(r[4])}
    return {"phone_number_id":"","access_token":"","verify_token":"plc_bot_verify","webhook_port":5000,"bot_enabled":False}

def save_bot_settings(phone_id,token,verify_token,port,enabled):
    conn=sqlite3.connect(DB_PATH); c=conn.cursor()
    c.execute("UPDATE bot_settings SET phone_number_id=?,access_token=?,verify_token=?,webhook_port=?,bot_enabled=? WHERE id=1",
              (phone_id,token,verify_token,port,int(enabled))); conn.commit(); conn.close()

def wa_cloud_send(phone_number_id,access_token,to_number,message_text):
    """Send a message via WhatsApp Cloud API"""
    url=f"https://graph.facebook.com/v18.0/{phone_number_id}/messages"
    headers={"Authorization":f"Bearer {access_token}","Content-Type":"application/json"}
    payload=json.dumps({"messaging_product":"whatsapp","to":to_number,"type":"text","text":{"body":message_text}})
    try:
        req=Request(url,data=payload.encode("utf-8"),headers=headers,method="POST")
        resp=urlopen(req,timeout=10); return json.loads(resp.read().decode())
    except Exception as e: return {"error":str(e)}

class WhatsAppWebhookHandler(BaseHTTPRequestHandler):
    """Webhook handler for receiving WhatsApp messages and auto-replying"""
    agent=SmartAgent(); bot_settings={}; log_callback=None
    def do_GET(self):
        from urllib.parse import urlparse,parse_qs
        query=parse_qs(urlparse(self.path).query)
        mode=query.get("hub.mode",[None])[0]; token=query.get("hub.verify_token",[None])[0]
        challenge=query.get("hub.challenge",[""])[0]
        if mode=="subscribe" and token==self.bot_settings.get("verify_token"):
            self.send_response(200); self.send_header("Content-Type","text/plain"); self.end_headers()
            self.wfile.write(challenge.encode())
            if self.log_callback: self.log_callback("✅ تم التحقق من webhook بنجاح")
        else: self.send_response(403); self.end_headers()
    def do_POST(self):
        cl=int(self.headers.get("Content-Length",0)); body=self.rfile.read(cl)
        self.send_response(200); self.end_headers()
        try:
            data=json.loads(body)
            for entry in data.get("entry",[]):
                for change in entry.get("changes",[]):
                    for msg in change.get("value",{}).get("messages",[]):
                        if msg.get("type")=="text":
                            from_num=msg["from"]; text=msg["text"]["body"]
                            if self.log_callback: self.log_callback(f"📩 رسالة من {from_num}: {text}")
                            response=self.agent.process(text)
                            s=self.bot_settings
                            if s.get("phone_number_id") and s.get("access_token"):
                                wa_cloud_send(s["phone_number_id"],s["access_token"],from_num,response)
                                if self.log_callback: self.log_callback(f"📤 رد إلى {from_num}")
        except Exception as e:
            if self.log_callback: self.log_callback(f"❌ خطأ: {e}")
    def log_message(self,fmt,*args): pass

# ── PLC ───────────────────────────────────────────────────────────────────────
class DeltaPLC:
    # Delta DVP D-register Modbus addresses: base 0x1000 + D_number
    REGISTER_MAP={"cement_tank1":0x11B0,"cement_tank2":0x11BE,"production_qty":0x11C0,
                  "mix_count":0x1244,"gravel":0x1258}
    # 32-bit registers (read 2 consecutive regs, low word first)
    # D430+D431=tank1, D444+D445=tank2, D602+D603=fine_material
    REGISTER_MAP_32={"tank1_balance":0x11AE,"tank2_balance":0x11BC,"fine_material":0x125A}
    SLAVE_ID=0x01
    def __init__(self): self.ser=None; self.connected=False; self.lock=threading.Lock(); self.protocol="ASCII"
    def connect(self,port,baud=9600,protocol="ASCII"):
        try:
            self.protocol=protocol.upper()
            if self.protocol=="RTU":
                self.ser=serial.Serial(port=port,baudrate=baud,bytesize=serial.EIGHTBITS,
                    parity=serial.PARITY_EVEN,stopbits=serial.STOPBITS_ONE,
                    timeout=1.5,write_timeout=1.0)
            else:  # ASCII (Delta DVP default)
                self.ser=serial.Serial(port=port,baudrate=baud,bytesize=serial.SEVENBITS,
                    parity=serial.PARITY_EVEN,stopbits=serial.STOPBITS_ONE,
                    timeout=1.5,write_timeout=1.0)
            self.connected=True; return True
        except: self.connected=False; return False
    def disconnect(self):
        if self.ser and self.ser.is_open: self.ser.close()
        self.connected=False
    def read_register(self,address):
        if not self.connected or not self.ser: return None
        with self.lock:
            if self.protocol=="RTU": return self._read_rtu(address)
            else: return self._read_ascii(address)
    def read_register_32(self,address):
        """Read 32-bit value from two consecutive D registers (low word at address, high word at address+1)"""
        if not self.connected or not self.ser: return None
        with self.lock:
            if self.protocol=="RTU": return self._read_rtu_32(address)
            else: return self._read_ascii_32(address)
    # ── Modbus ASCII (Delta DVP default: 7-E-1) ──
    def _read_ascii(self,address):
        try:
            slave=self.SLAVE_ID; func=0x03; qty=0x0001
            body="%02X%02X%04X%04X"%(slave,func,address,qty)
            lrc=self._lrc_hex(body)
            msg=":%s%s\r\n"%(body,lrc)
            self.ser.reset_input_buffer()
            self.ser.write(msg.encode("ascii"))
            time.sleep(0.1)
            resp=self.ser.read_until(b"\n")
            if not resp: resp=self.ser.read(64)
            resp_str=resp.decode("ascii",errors="replace").strip()
            if not resp_str.startswith(":") or len(resp_str)<13: return None
            # Check error response
            if int(resp_str[3:5],16)&0x80: return None
            # Extract value directly: :SS FF BB DDDD LRC → data at chars 7..11
            return int(resp_str[7:11],16)
        except: return None
    def _read_ascii_32(self,address):
        """Read 2 consecutive registers via ASCII and combine to 32-bit (Delta: low word first)"""
        try:
            slave=self.SLAVE_ID; func=0x03; qty=0x0002
            body="%02X%02X%04X%04X"%(slave,func,address,qty)
            lrc=self._lrc_hex(body)
            msg=":%s%s\r\n"%(body,lrc)
            self.ser.reset_input_buffer()
            self.ser.write(msg.encode("ascii"))
            time.sleep(0.1)
            resp=self.ser.read_until(b"\n")
            if not resp: resp=self.ser.read(128)
            resp_str=resp.decode("ascii",errors="replace").strip()
            # Response: :SS FF 04 LLLL HHHH LRC  (17 chars min)
            if not resp_str.startswith(":") or len(resp_str)<17: return None
            if int(resp_str[3:5],16)&0x80: return None
            low_word=int(resp_str[7:11],16)
            high_word=int(resp_str[11:15],16)
            return (high_word<<16)|low_word
        except: return None
    # ── Modbus RTU (8-E-1) ──
    def _read_rtu(self,address):
        try:
            frame=struct.pack(">BBHH",self.SLAVE_ID,0x03,address,0x0001); crc=self._crc16(frame)
            self.ser.reset_input_buffer()
            time.sleep(0.06)
            self.ser.write(frame+struct.pack("<H",crc))
            resp=self.ser.read(32)
            if len(resp)<5: return None
            if resp[1]&0x80: return None
            if len(resp)<7: return None
            resp_crc=struct.unpack("<H",resp[5:7])[0]
            if resp_crc!=self._crc16(resp[:5]): return None
            return struct.unpack(">H",resp[3:5])[0]
        except: return None
    def _read_rtu_32(self,address):
        """Read 2 consecutive registers via RTU and combine to 32-bit (Delta: low word first)"""
        try:
            frame=struct.pack(">BBHH",self.SLAVE_ID,0x03,address,0x0002); crc=self._crc16(frame)
            self.ser.reset_input_buffer()
            time.sleep(0.06)
            self.ser.write(frame+struct.pack("<H",crc))
            resp=self.ser.read(32)
            if len(resp)<9: return None
            if resp[1]&0x80: return None
            resp_crc=struct.unpack("<H",resp[7:9])[0]
            if resp_crc!=self._crc16(resp[:7]): return None
            low_word=struct.unpack(">H",resp[3:5])[0]
            high_word=struct.unpack(">H",resp[5:7])[0]
            return (high_word<<16)|low_word
        except: return None
    @staticmethod
    def _lrc_hex(body_hex):
        """Modbus ASCII LRC checksum (hex string in, hex string out)"""
        total=sum(int(body_hex[i:i+2],16) for i in range(0,len(body_hex),2))&0xFF
        return "%02X"%((~total+1)&0xFF)
    @staticmethod
    def _crc16(data):
        """Modbus RTU CRC16 checksum"""
        crc=0xFFFF
        for b in data:
            crc^=b
            for _ in range(8): crc=(crc>>1)^0xA001 if crc&1 else crc>>1
        return crc
    def read_all(self):
        result={}
        for k,a in self.REGISTER_MAP.items():
            result[k]=self.read_register(a) or 0
            time.sleep(0.15)
        return result
    def read_tank_balances(self):
        """Read 32-bit tank balance registers (D430/D431 and D444/D445)"""
        result={}
        for k,a in self.REGISTER_MAP_32.items():
            result[k]=self.read_register_32(a) or 0
            time.sleep(0.15)
        return result
    @staticmethod
    def list_ports(): return [p.device for p in serial.tools.list_ports.comports()]

# ── Palette ───────────────────────────────────────────────────────────────────
C={"bg":"#0D1117","surface":"#161B22","panel":"#1C2230","accent":"#F0A500","accent2":"#E05C00",
   "whatsapp":"#25D366","text":"#E6EDF3","muted":"#8B949E","success":"#3FB950",
   "danger":"#F85149","border":"#30363D","highlight":"#1F2A3C","chart_bg":"#161B22"}
BRICK_TYPES=["طوب 25","طوب 20","طوب 15","طوب 10","بردورة","كتيبة","بلاطة","أخرى"]
HDR_COLS=["التاريخ","نوع الطوب","الإنتاج","الخلطات","خزان١","خزان٢","الصرار","الناعمة","ملاحظات"]

# ── Report helpers ────────────────────────────────────────────────────────────
def rows_to_table(rows):
    """Convert DB rows to list-of-lists for reports"""
    return [[r[1],r[2],r[3],r[4],r[5],r[6],r[7],r[8],r[9]] for r in rows]

def totals_row(rows):
    if not rows: return [0]*6
    return [sum(r[3] for r in rows),sum(r[4] for r in rows),sum(r[5] for r in rows),
            sum(r[6] for r in rows),sum(r[7] for r in rows),sum(r[8] for r in rows)]

def export_excel(rows, title, path):
    wb=openpyxl.Workbook(); ws=wb.active; ws.title="تقرير"
    ws.sheet_view.rightToLeft=True
    # Title
    ws.merge_cells("A1:I1")
    tc=ws["A1"]; tc.value=title; tc.font=Font(bold=True,size=14,color="FFFFFF")
    tc.fill=PatternFill("solid",fgColor="1C2230"); tc.alignment=Alignment(horizontal="center",vertical="center")
    ws.row_dimensions[1].height=30
    # Header
    hdr_fill=PatternFill("solid",fgColor="F0A500")
    for ci,h in enumerate(HDR_COLS,1):
        cell=ws.cell(row=2,column=ci,value=h)
        cell.font=Font(bold=True,color="0D1117"); cell.fill=hdr_fill
        cell.alignment=Alignment(horizontal="center")
        ws.column_dimensions[cell.column_letter].width=14
    # Data
    alt_fill=PatternFill("solid",fgColor="1C2230")
    for ri,row in enumerate(rows_to_table(rows),3):
        for ci,val in enumerate(row,1):
            cell=ws.cell(row=ri,column=ci,value=val)
            cell.alignment=Alignment(horizontal="center")
            if ri%2==0: cell.fill=alt_fill
    # Totals
    tr=len(rows)+3
    ws.cell(row=tr,column=1,value="الإجمالي").font=Font(bold=True)
    tot=totals_row(rows)
    for ci,v in zip([3,4,5,6,7,8],tot):
        cell=ws.cell(row=tr,column=ci,value=v)
        cell.font=Font(bold=True,color="F0A500"); cell.fill=PatternFill("solid",fgColor="161B22")
    wb.save(path)

def export_pdf(rows, title, path):
    doc=SimpleDocTemplate(path,pagesize=A4,rightMargin=1*cm,leftMargin=1*cm,topMargin=1.5*cm,bottomMargin=1*cm)
    styles=getSampleStyleSheet()
    title_style=ParagraphStyle("t",parent=styles["Title"],fontSize=16,textColor=colors.HexColor("#F0A500"),alignment=1)
    elements=[Paragraph(title,title_style),Spacer(1,0.4*cm)]
    # Table data
    data=[HDR_COLS]+[[str(v) for v in r] for r in rows_to_table(rows)]
    tot=totals_row(rows)
    data.append(["الإجمالي","—",str(tot[0]),str(tot[1]),str(tot[2]),str(tot[3]),str(tot[4]),str(tot[5]),""])
    col_widths=[2.2*cm,2*cm,2*cm,1.8*cm,1.8*cm,1.8*cm,1.8*cm,1.8*cm,2.5*cm]
    t=Table(data,colWidths=col_widths,repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND",(0,0),(-1,0),colors.HexColor("#F0A500")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.HexColor("#0D1117")),
        ("FONTNAME",(0,0),(-1,-1),"Helvetica"),("FONTSIZE",(0,0),(-1,-1),8),
        ("ALIGN",(0,0),(-1,-1),"CENTER"),("VALIGN",(0,0),(-1,-1),"MIDDLE"),
        ("ROWBACKGROUNDS",(0,1),(-1,-2),[colors.HexColor("#1C2230"),colors.HexColor("#161B22")]),
        ("TEXTCOLOR",(0,1),(-1,-2),colors.white),
        ("BACKGROUND",(0,-1),(-1,-1),colors.HexColor("#1F2A3C")),
        ("TEXTCOLOR",(0,-1),(-1,-1),colors.HexColor("#F0A500")),
        ("FONTNAME",(0,-1),(-1,-1),"Helvetica-Bold"),
        ("GRID",(0,0),(-1,-1),0.3,colors.HexColor("#30363D")),
        ("ROWHEIGHT",(0,0),(-1,-1),16),
    ]))
    elements.append(t)
    # Summary paragraph
    elements.append(Spacer(1,0.5*cm))
    elements.append(Paragraph(f"إجمالي السجلات: {len(rows)}  |  إجمالي الإنتاج: {tot[0]:,} قطعة",
                               ParagraphStyle("s",fontSize=9,textColor=colors.HexColor("#8B949E"),alignment=1)))
    doc.build(elements)

# ── App ───────────────────────────────────────────────────────────────────────
# ── Login Window ─────────────────────────────────────────────────────────────
class LoginWindow(tk.Tk):
    def __init__(self):
        super().__init__()
        init_db()
        self.title("تسجيل الدخول - نظام مراقبة الإنتاج")
        self.geometry("420x380"); self.resizable(False,False); self.configure(bg=C["bg"])
        self.result_user=None; self.result_role=None
        # Center window
        self.update_idletasks()
        x=(self.winfo_screenwidth()-420)//2; y=(self.winfo_screenheight()-380)//2
        self.geometry(f"420x380+{x}+{y}")
        # Build login UI
        tk.Label(self,text="🔒",font=("Segoe UI Emoji",36),bg=C["bg"],fg=C["accent"]).pack(pady=(30,4))
        tk.Label(self,text="نظام مراقبة الإنتاج",font=("Tahoma",16,"bold"),bg=C["bg"],fg=C["text"]).pack(pady=(0,20))
        card=tk.Frame(self,bg=C["surface"],padx=30,pady=20); card.pack(padx=40,fill="x")
        tk.Label(card,text="اسم المستخدم:",font=("Tahoma",11),bg=C["surface"],fg=C["muted"],anchor="e").pack(fill="x",pady=(0,2))
        self.user_var=tk.StringVar(value="admin")
        self.user_entry=tk.Entry(card,textvariable=self.user_var,font=("Tahoma",12),bg=C["panel"],fg=C["text"],
                                 insertbackground=C["text"],relief="flat",justify="center")
        self.user_entry.pack(fill="x",ipady=6,pady=(0,10))
        tk.Label(card,text="كلمة المرور:",font=("Tahoma",11),bg=C["surface"],fg=C["muted"],anchor="e").pack(fill="x",pady=(0,2))
        self.pw_var=tk.StringVar()
        self.pw_entry=tk.Entry(card,textvariable=self.pw_var,font=("Tahoma",12),bg=C["panel"],fg=C["text"],
                               insertbackground=C["text"],relief="flat",justify="center",show="*")
        self.pw_entry.pack(fill="x",ipady=6,pady=(0,14))
        self.pw_entry.bind("<Return>",lambda e: self._do_login())
        tk.Button(card,text="دخول",command=self._do_login,font=("Tahoma",12,"bold"),bg=C["accent"],
                  fg=C["bg"],activebackground=C["highlight"],relief="flat",cursor="hand2",padx=20,pady=6).pack(fill="x")
        self.msg_lbl=tk.Label(self,text="كلمة المرور الافتراضية: admin",font=("Tahoma",9),bg=C["bg"],fg=C["muted"])
        self.msg_lbl.pack(pady=10)
        self.pw_entry.focus_set()
    def _do_login(self):
        u=self.user_var.get().strip(); p=self.pw_var.get()
        if not u or not p: self.msg_lbl.config(text="الرجاء إدخال اسم المستخدم وكلمة المرور",fg=C["danger"]); return
        role=verify_login(u,p)
        if role:
            self.result_user=u; self.result_role=role; self.destroy()
        else:
            self.msg_lbl.config(text="اسم المستخدم أو كلمة المرور غير صحيحة",fg=C["danger"])
            self.pw_var.set("")

# ── App ───────────────────────────────────────────────────────────────────────
class PLCApp(tk.Tk):
    def __init__(self,username="admin",role="admin"):
        super().__init__()
        init_db(); self.plc=DeltaPLC(); self.auto_read=False
        self.current_user=username; self.current_role=role
        self.wa_settings=load_wa_settings();
        self.wa_scheduler_running=True
        self.archive_scheduler_running = True
        self.backup_scheduler_running = True
        self.alerts_scheduler_running = True
        self.agent=LLMAgent(fallback=SmartAgent())
        self._last_agent_response=""; self._webhook_server=None
        self.alert_engine=AlertEngine()
        self._last_good_port=None
        self._plc_last={}; self._plc_last_ts=None
        self.title("نظام مراقبة الإنتاج - Delta PLC")
        self.geometry("1350x860"); self.minsize(1200,740); self.configure(bg=C["bg"]); self.resizable(True,True)
        self.f_title=("Tahoma",20,"bold"); self.f_header=("Tahoma",13,"bold")
        self.f_label=("Tahoma",11); self.f_value=("Tahoma",16,"bold")
        self.f_small=("Tahoma",9); self.f_btn=("Tahoma",11,"bold")
        self._build_ui(); self._load_records(); self._load_cement_records();
        self._start_wa_scheduler()
        self._start_archive_scheduler()
        self._start_backup_scheduler()
        self._start_alerts_scheduler()
        # Auto-start webhook if enabled
        bot=load_bot_settings()
        if bot["bot_enabled"]: self._start_webhook_server()

    # ══ UI ═══════════════════════════════════════════════════════════════════
    def _build_ui(self):
        hdr=tk.Frame(self,bg=C["surface"],height=64); hdr.pack(fill="x"); hdr.pack_propagate(False)
        tk.Label(hdr,text="⚙",font=("Segoe UI Emoji",26),bg=C["surface"],fg=C["accent"]).pack(side="right",padx=(0,18),pady=10)
        tk.Label(hdr,text="نظام مراقبة الإنتاج — Delta PLC RS232",font=self.f_title,bg=C["surface"],fg=C["text"]).pack(side="right",padx=6,pady=10)
        self.status_lbl=tk.Label(hdr,text="● غير متصل",font=self.f_label,bg=C["surface"],fg=C["danger"]); self.status_lbl.pack(side="left",padx=18)
        self.wa_status_lbl=tk.Label(hdr,text="",font=self.f_small,bg=C["surface"],fg=C["whatsapp"]); self.wa_status_lbl.pack(side="left",padx=8)
        self.clock_lbl=tk.Label(hdr,text="",font=self.f_label,bg=C["surface"],fg=C["muted"]); self.clock_lbl.pack(side="left",padx=4)
        # User info & actions
        user_fr=tk.Frame(hdr,bg=C["surface"]); user_fr.pack(side="left",padx=8)
        tk.Label(user_fr,text=f"👤 {self.current_user}",font=self.f_small,bg=C["surface"],fg=C["text"]).pack(side="left",padx=4)
        tk.Button(user_fr,text="🔑",command=self._change_password_dialog,font=("Segoe UI Emoji",10),bg=C["surface"],
                  fg=C["muted"],relief="flat",cursor="hand2",bd=0).pack(side="left")
        if self.current_role=="admin":
            tk.Button(user_fr,text="👥",command=self._manage_users_dialog,font=("Segoe UI Emoji",10),bg=C["surface"],
                      fg=C["muted"],relief="flat",cursor="hand2",bd=0).pack(side="left")
        self._tick_clock()
        style=ttk.Style(self); style.theme_use("clam")
        style.configure("TNotebook",background=C["bg"],borderwidth=0)
        style.configure("TNotebook.Tab",background=C["panel"],foreground=C["muted"],font=self.f_label,padding=(14,8),borderwidth=0)
        style.map("TNotebook.Tab",background=[("selected",C["surface"])],foreground=[("selected",C["accent"])])
        nb=ttk.Notebook(self); nb.pack(fill="both",expand=True)
        self.tab_dashboard=tk.Frame(nb,bg=C["bg"])
        self.tab_monitor =tk.Frame(nb,bg=C["bg"])
        self.tab_history =tk.Frame(nb,bg=C["bg"])
        self.tab_cement  =tk.Frame(nb,bg=C["bg"])
        self.tab_reports =tk.Frame(nb,bg=C["bg"])
        self.tab_shifts  =tk.Frame(nb,bg=C["bg"])
        self.tab_alerts  =tk.Frame(nb,bg=C["bg"])
        self.tab_whatsapp=tk.Frame(nb,bg=C["bg"])
        self.tab_reset   =tk.Frame(nb,bg=C["bg"])
        self.tab_archive =tk.Frame(nb,bg=C["bg"])
        self.tab_agent   =tk.Frame(nb,bg=C["bg"])
        self.tab_settings=tk.Frame(nb,bg=C["bg"])
        nb.add(self.tab_dashboard,text="  📊  اللوحة الرئيسية  ")
        nb.add(self.tab_monitor, text="  📟  المراقبة والإدخال  ")
        nb.add(self.tab_history, text="  🗂  سجل الإنتاج  ")
        nb.add(self.tab_cement,  text="  🏗  مخزون الأسمنت  ")
        nb.add(self.tab_reports, text="  📈  التقارير  ")
        nb.add(self.tab_shifts,  text="  👷  الورديات والمشغلين  ")
        nb.add(self.tab_alerts,  text="  🔔  التنبيهات  ")
        nb.add(self.tab_whatsapp,text="  💬  واتساب  ")
        nb.add(self.tab_reset,   text="  🔄  مسح الرجسترات  ")
        nb.add(self.tab_archive, text="  💾  تخزين الإنتاج  ")
        nb.add(self.tab_agent,   text="  🤖  المساعد الذكي  ")
        nb.add(self.tab_settings,text="  ⚙  الإعدادات  ")
        self.notebook=nb
        self._build_dashboard_tab()
        self._build_monitor_tab(); self._build_history_tab(); self._build_cement_tab()
        self._build_reports_tab(); self._build_shifts_tab(); self._build_alerts_tab()
        self._build_whatsapp_tab(); self._build_reset_tab(); self._build_archive_tab()
        self._build_agent_tab(); self._build_settings_tab()
        # Refresh dashboard every 20s
        self.after(20_000,self._periodic_dashboard_refresh)

    # ══ Monitor Tab ═══════════════════════════════════════════════════════════
    def _build_monitor_tab(self):
        root=self.tab_monitor
        self.live_labels = {}
        cf=tk.Frame(root,bg=C["surface"],pady=10); cf.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(cf,text="منفذ COM:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.port_var=tk.StringVar(); ports=DeltaPLC.list_ports() or ["COM1","COM2","COM3"]
        self.port_cb=ttk.Combobox(cf,textvariable=self.port_var,values=ports,width=10,font=self.f_label,state="readonly")
        self.port_cb.pack(side="right",padx=4)
        if ports: self.port_cb.current(0)
        tk.Label(cf,text="Baud:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(10,4))
        self.baud_var=tk.StringVar(value="9600")
        ttk.Combobox(cf,textvariable=self.baud_var,state="readonly",values=["9600","19200","38400","57600","115200"],width=8,font=self.f_label).pack(side="right",padx=4)
        tk.Label(cf,text="Protocol:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(10,4))
        self.proto_var=tk.StringVar(value="ASCII")
        ttk.Combobox(cf,textvariable=self.proto_var,state="readonly",values=["ASCII","RTU"],width=6,font=self.f_label).pack(side="right",padx=4)
        self._btn(cf,"🔌 اتصال",self._connect,C["accent"]).pack(side="right",padx=6)
        self._btn(cf,"⛔ قطع",self._disconnect,C["danger"]).pack(side="right",padx=4)
        self._btn(cf,"🔄 تحديث",self._refresh_ports,C["muted"]).pack(side="right",padx=4)
        self.auto_var=tk.BooleanVar(value=False)
        tk.Checkbutton(cf,text="قراءة تلقائية كل 5 ث",variable=self.auto_var,command=self._toggle_auto,
                       bg=C["surface"],fg=C["text"],selectcolor=C["panel"],activebackground=C["surface"],font=self.f_small).pack(side="left",padx=14)
        tk.Frame(root,bg=C["border"],height=1).pack(fill="x",padx=18,pady=8)
        gf=tk.Frame(root,bg=C["bg"]); gf.pack(fill="x",padx=18,pady=4)
        self.live_vars={}
        cards=[("production_qty","الإنتاج الكلي","🧱","D448"),("mix_count","عدد الخلطات","🔢","D580"),
               ("cement_tank1","خزان الأسمنت ١","🏗","D432"),("cement_tank2","خزان الأسمنت ٢","🏗","D446"),
               ("gravel","الصرار (حصمة)","⛰","D600"),("fine_material","الناعمة (رمل)","🌾","D602")]
        for col,(key,lbl,icon,reg) in enumerate(cards): self._live_card(gf,key,lbl,icon,reg,col)
        tk.Frame(root,bg=C["border"],height=1).pack(fill="x",padx=18,pady=10)
        fo=tk.Frame(root,bg=C["surface"]); fo.pack(fill="x",padx=18,pady=4)
        tk.Label(fo,text="تسجيل بيانات الإنتاج",font=self.f_header,bg=C["surface"],fg=C["accent"]).grid(row=0,column=0,columnspan=8,padx=14,pady=(10,6),sticky="e")
        fields=[("التاريخ","date",None),("نوع الطوب","brick_type",BRICK_TYPES),("الإنتاج","production_qty",None),
                ("عدد الخلطات","mix_count",None),("خزان أسمنت ١","cement_tank1",None),
                ("خزان أسمنت ٢","cement_tank2",None),("الصرار","gravel",None),("الناعمة","fine_material",None)]
        self.form_vars={}
        for col,(lbl,key,opts) in enumerate(fields):
            fr=tk.Frame(fo,bg=C["surface"]); fr.grid(row=1,column=col,padx=8,pady=6,sticky="ew"); fo.columnconfigure(col,weight=1)
            tk.Label(fr,text=lbl,font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(anchor="e")
            if key=="date":
                var=tk.StringVar(value=date.today().strftime("%Y-%m-%d"))
                ent=tk.Entry(fr,textvariable=var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",justify="center",width=12)
            elif opts:
                var=tk.StringVar(value=opts[0])
                ent=ttk.Combobox(fr,textvariable=var,values=opts,font=self.f_label,width=10,state="readonly")
            else:
                var=tk.StringVar(value="0")
                ent=tk.Entry(fr,textvariable=var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",justify="center",width=10)
            ent.pack(fill="x",ipady=4); self.form_vars[key]=var
        # Shift + operator row (new)
        meta=tk.Frame(fo,bg=C["surface"]); meta.grid(row=2,column=0,columnspan=8,padx=8,pady=(6,0),sticky="ew")
        tk.Label(meta,text="الوردية:",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(6,2))
        self.shift_var=tk.StringVar(value=current_shift())
        ttk.Combobox(meta,textvariable=self.shift_var,values=[s[0] for s in SHIFTS],
                     state="readonly",width=10,font=self.f_label).pack(side="right",padx=4)
        tk.Label(meta,text="المشغل:",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(10,2))
        self.operator_var=tk.StringVar(value="")
        try: op_names=[""]+[r[1] for r in list_operators()]
        except Exception: op_names=[""]
        self.operator_cb=ttk.Combobox(meta,textvariable=self.operator_var,values=op_names,
                                       width=18,font=self.f_label)
        self.operator_cb.pack(side="right",padx=4)
        nf=tk.Frame(fo,bg=C["surface"]); nf.grid(row=3,column=0,columnspan=5,padx=8,pady=4,sticky="ew")
        tk.Label(nf,text="ملاحظات:",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right")
        self.notes_var=tk.StringVar()
        tk.Entry(nf,textvariable=self.notes_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",width=40).pack(side="right",padx=6,fill="x",expand=True,ipady=4)
        bf=tk.Frame(fo,bg=C["surface"]); bf.grid(row=3,column=5,columnspan=3,padx=8,pady=4,sticky="ew")
        self._btn(bf,"📥 قراءة PLC",self._read_plc,C["accent2"]).pack(side="right",padx=4)
        self._btn(bf,"💾 حفظ",self._save_record,C["success"]).pack(side="right",padx=4)
        self._btn(bf,"📲 واتساب",self._send_wa_now,C["whatsapp"]).pack(side="right",padx=4)

    def _live_card(self,parent,key,label,icon,reg,col):
        fr=tk.Frame(parent,bg=C["panel"]);
        fr.grid(row=0,column=col,padx=6,pady=4,sticky="ew"); 
        parent.columnconfigure(col,weight=1)
        tk.Label(fr,text=f"{icon}  {label}",font=self.f_small,bg=C["panel"],fg=C["muted"]).pack(pady=(10,2))
        var=tk.StringVar(value="—")
        tk.Label(fr,textvariable=var,font=self.f_value,bg=C["panel"],fg=C["accent"]).pack()
        tk.Label(fr,text=reg,font=("Courier",9),bg=C["panel"],fg=C["border"]).pack(pady=(0,8))
        self.live_vars[key]=var

    # ══ History Tab ═══════════════════════════════════════════════════════════
    def _build_history_tab(self):
        root=self.tab_history
        fbar=tk.Frame(root,bg=C["surface"],pady=8); fbar.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(fbar,text="من:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.f_date_from=tk.StringVar()
        tk.Entry(fbar,textvariable=self.f_date_from,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",width=12,justify="center").pack(side="right",padx=4,ipady=3)
        tk.Label(fbar,text="إلى:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(6,4))
        self.f_date_to=tk.StringVar()
        tk.Entry(fbar,textvariable=self.f_date_to,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",width=12,justify="center").pack(side="right",padx=4,ipady=3)
        tk.Label(fbar,text="نوع الطوب:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(6,4))
        self.f_brick=tk.StringVar(value="الكل")
        ttk.Combobox(fbar,textvariable=self.f_brick,values=["الكل"]+BRICK_TYPES,width=10,font=self.f_label,state="readonly").pack(side="right",padx=4)
        self._btn(fbar,"🔍 بحث",self._search_records,C["accent"]).pack(side="right",padx=8)
        self._btn(fbar,"📋 الكل",self._load_records,C["muted"]).pack(side="right",padx=4)
        self._btn(fbar,"🗑 حذف",self._delete_selected,C["danger"]).pack(side="left",padx=8)
        self.summary_lbl=tk.Label(root,text="",font=self.f_small,bg=C["bg"],fg=C["muted"]); self.summary_lbl.pack(anchor="e",padx=22,pady=2)
        cols=("id","التاريخ","نوع الطوب","الإنتاج","الخلطات","خزان١","خزان٢","صرار","ناعمة","ملاحظات")
        col_w=(40,100,90,80,70,70,70,70,70,150)
        sty=ttk.Style()
        sty.configure("Hist.Treeview",background=C["panel"],foreground=C["text"],fieldbackground=C["panel"],rowheight=30,font=("Tahoma",10))
        sty.configure("Hist.Treeview.Heading",background=C["highlight"],foreground=C["accent"],font=("Tahoma",10,"bold"),relief="flat")
        sty.map("Hist.Treeview",background=[("selected",C["highlight"])],foreground=[("selected",C["accent"])])
        tf=tk.Frame(root,bg=C["bg"]); tf.pack(fill="both",expand=True,padx=18,pady=(4,14))
        self.tree=ttk.Treeview(tf,columns=cols,show="headings",style="Hist.Treeview",selectmode="browse")
        for c,w in zip(cols,col_w): self.tree.heading(c,text=c); self.tree.column(c,width=w,anchor="center",minwidth=30)
        vsb=ttk.Scrollbar(tf,orient="vertical",command=self.tree.yview); self.tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right",fill="y"); self.tree.pack(fill="both",expand=True)

    # ══ Reports Tab ═══════════════════════════════════════════════════════════
    def _build_reports_tab(self):
        root=self.tab_reports
        # ── Top controls ──
        ctrl=tk.Frame(root,bg=C["surface"],pady=12); ctrl.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(ctrl,text="📊  التقارير",font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(side="right",padx=14)

        # Report type selector
        self.rpt_type=tk.StringVar(value="daily")
        types_fr=tk.Frame(ctrl,bg=C["surface"]); types_fr.pack(side="right",padx=20)
        for txt,val in [("يومي مفصّل","daily"),("أسبوعي","weekly"),("شهري","monthly"),("مقارنة فترتين","compare")]:
            tk.Radiobutton(types_fr,text=txt,variable=self.rpt_type,value=val,
                           command=self._on_rpt_type_change,
                           bg=C["surface"],fg=C["text"],selectcolor=C["panel"],
                           activebackground=C["surface"],font=self.f_label).pack(side="right",padx=8)

        # Export buttons
        exp_fr=tk.Frame(ctrl,bg=C["surface"]); exp_fr.pack(side="left",padx=14)
        self._btn(exp_fr,"🖨 طباعة",    self._print_report,  C["muted"]).pack(side="left",padx=4)
        self._btn(exp_fr,"📗 Excel",    self._export_excel,  C["success"]).pack(side="left",padx=4)
        self._btn(exp_fr,"📕 PDF",      self._export_pdf,    C["danger"]).pack(side="left",padx=4)

        tk.Frame(root,bg=C["border"],height=1).pack(fill="x",padx=18,pady=6)

        # ── Date filters (dynamic) ──
        self.rpt_filter_frame=tk.Frame(root,bg=C["bg"]); self.rpt_filter_frame.pack(fill="x",padx=18,pady=4)
        self._build_daily_filter()   # default

        tk.Frame(root,bg=C["border"],height=1).pack(fill="x",padx=18,pady=4)

        # ── Main content area: paned window (table left, chart right) ──
        paned=tk.PanedWindow(root,orient="horizontal",bg=C["bg"],sashwidth=6,sashrelief="flat")
        paned.pack(fill="both",expand=True,padx=18,pady=(0,14))

        # Table side
        tbl_frame=tk.Frame(paned,bg=C["bg"])
        paned.add(tbl_frame,minsize=400)

        self.rpt_summary_lbl=tk.Label(tbl_frame,text="",font=self.f_small,bg=C["bg"],fg=C["muted"])
        self.rpt_summary_lbl.pack(anchor="e",pady=(0,2))

        rcols=("التاريخ","نوع الطوب","الإنتاج","الخلطات","خزان١","خزان٢","صرار","ناعمة")
        rcol_w=(100,90,80,70,70,70,70,70)
        sty2=ttk.Style()
        sty2.configure("Rpt.Treeview",background=C["panel"],foreground=C["text"],fieldbackground=C["panel"],rowheight=28,font=("Tahoma",10))
        sty2.configure("Rpt.Treeview.Heading",background=C["highlight"],foreground=C["accent"],font=("Tahoma",10,"bold"),relief="flat")
        sty2.map("Rpt.Treeview",background=[("selected",C["highlight"])],foreground=[("selected",C["accent"])])
        self.rpt_tree=ttk.Treeview(tbl_frame,columns=rcols,show="headings",style="Rpt.Treeview")
        for c,w in zip(rcols,rcol_w): self.rpt_tree.heading(c,text=c); self.rpt_tree.column(c,width=w,anchor="center",minwidth=40)
        rvsb=ttk.Scrollbar(tbl_frame,orient="vertical",command=self.rpt_tree.yview)
        self.rpt_tree.configure(yscrollcommand=rvsb.set)
        rvsb.pack(side="right",fill="y"); self.rpt_tree.pack(fill="both",expand=True)

        # Totals bar
        self.rpt_totals_frame=tk.Frame(tbl_frame,bg=C["surface"]); self.rpt_totals_frame.pack(fill="x",pady=(4,0))
        self.rpt_total_vars={}
        for key,lbl in [("prod","الإنتاج"),("mix","الخلطات"),("t1","خزان١"),("t2","خزان٢"),("grv","صرار"),("fin","ناعمة")]:
            fr=tk.Frame(self.rpt_totals_frame,bg=C["surface"]); fr.pack(side="right",padx=10,pady=6)
            tk.Label(fr,text=lbl,font=self.f_small,bg=C["surface"],fg=C["muted"]).pack()
            v=tk.StringVar(value="0"); self.rpt_total_vars[key]=v
            tk.Label(fr,textvariable=v,font=("Tahoma",12,"bold"),bg=C["surface"],fg=C["accent"]).pack()

        # Chart side
        self.chart_frame=tk.Frame(paned,bg=C["bg"])
        paned.add(self.chart_frame,minsize=350)
        self.chart_canvas=None

        # Store current rows for export
        self._current_rpt_rows=[]
        self._current_rpt_title="تقرير الإنتاج"

    def _on_rpt_type_change(self):
        for w in self.rpt_filter_frame.winfo_children(): w.destroy()
        t=self.rpt_type.get()
        if t=="daily":   self._build_daily_filter()
        elif t=="weekly": self._build_weekly_filter()
        elif t=="monthly":self._build_monthly_filter()
        elif t=="compare":self._build_compare_filter()

    # ── Filter builders ──
    def _build_daily_filter(self):
        fr=self.rpt_filter_frame
        tk.Label(fr,text="التاريخ:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.rpt_d1=tk.StringVar(value=date.today().strftime("%Y-%m-%d"))
        tk.Entry(fr,textvariable=self.rpt_d1,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=14,justify="center").pack(side="right",padx=4,ipady=3)
        self._btn(fr,"🔍 عرض",self._run_report,C["accent"]).pack(side="right",padx=10)

    def _build_weekly_filter(self):
        fr=self.rpt_filter_frame
        tk.Label(fr,text="بداية الأسبوع:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=(0,4))
        mon=(date.today()-timedelta(days=date.today().weekday())).strftime("%Y-%m-%d")
        self.rpt_d1=tk.StringVar(value=mon)
        tk.Entry(fr,textvariable=self.rpt_d1,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=14,justify="center").pack(side="right",padx=4,ipady=3)
        self._btn(fr,"🔍 عرض",self._run_report,C["accent"]).pack(side="right",padx=10)

    def _build_monthly_filter(self):
        fr=self.rpt_filter_frame
        tk.Label(fr,text="السنة:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.rpt_year=tk.StringVar(value=str(date.today().year))
        ttk.Combobox(fr,textvariable=self.rpt_year,values=[str(y) for y in range(2020,2031)],
                     width=6,font=self.f_label,state="readonly").pack(side="right",padx=4)
        tk.Label(fr,text="الشهر:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=(8,4))
        months=["يناير","فبراير","مارس","أبريل","مايو","يونيو","يوليو","أغسطس","سبتمبر","أكتوبر","نوفمبر","ديسمبر"]
        self.rpt_month=tk.StringVar(value=months[date.today().month-1])
        ttk.Combobox(fr,textvariable=self.rpt_month,values=months,width=10,font=self.f_label,state="readonly").pack(side="right",padx=4)
        self._btn(fr,"🔍 عرض",self._run_report,C["accent"]).pack(side="right",padx=10)

    def _build_compare_filter(self):
        fr=self.rpt_filter_frame
        tk.Label(fr,text="الفترة الأولى:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.rpt_d1=tk.StringVar(value=(date.today()-timedelta(days=13)).strftime("%Y-%m-%d"))
        self.rpt_d2=tk.StringVar(value=(date.today()-timedelta(days=7)).strftime("%Y-%m-%d"))
        self.rpt_d3=tk.StringVar(value=(date.today()-timedelta(days=6)).strftime("%Y-%m-%d"))
        self.rpt_d4=tk.StringVar(value=date.today().strftime("%Y-%m-%d"))
        for var in [self.rpt_d1,self.rpt_d2]:
            tk.Entry(fr,textvariable=var,font=self.f_label,bg=C["panel"],fg=C["text"],
                     insertbackground=C["text"],relief="flat",width=12,justify="center").pack(side="right",padx=3,ipady=3)
        tk.Label(fr,text="  الفترة الثانية:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=(8,4))
        for var in [self.rpt_d3,self.rpt_d4]:
            tk.Entry(fr,textvariable=var,font=self.f_label,bg=C["panel"],fg=C["text"],
                     insertbackground=C["text"],relief="flat",width=12,justify="center").pack(side="right",padx=3,ipady=3)
        self._btn(fr,"🔍 مقارنة",self._run_report,C["accent"]).pack(side="right",padx=10)

    # ── Run report ──
    def _run_report(self):
        t=self.rpt_type.get()
        if t=="daily":
            d=self.rpt_d1.get(); rows=fetch_records({"date_from":d,"date_to":d})
            title=f"تقرير الإنتاج اليومي — {d}"
            self._populate_rpt_tree(rows,title); self._draw_chart_daily(rows,d)
        elif t=="weekly":
            d1=self.rpt_d1.get(); d2=(datetime.strptime(d1,"%Y-%m-%d")+timedelta(days=6)).strftime("%Y-%m-%d")
            rows=fetch_records({"date_from":d1,"date_to":d2})
            title=f"تقرير أسبوعي — {d1} إلى {d2}"
            self._populate_rpt_tree(rows,title); self._draw_chart_period(rows,title)
        elif t=="monthly":
            months=["يناير","فبراير","مارس","أبريل","مايو","يونيو","يوليو","أغسطس","سبتمبر","أكتوبر","نوفمبر","ديسمبر"]
            m=months.index(self.rpt_month.get())+1; y=int(self.rpt_year.get())
            _,last=calendar.monthrange(y,m)
            d1=f"{y}-{m:02d}-01"; d2=f"{y}-{m:02d}-{last:02d}"
            rows=fetch_records({"date_from":d1,"date_to":d2})
            title=f"تقرير شهري — {self.rpt_month.get()} {y}"
            self._populate_rpt_tree(rows,title); self._draw_chart_period(rows,title)
        elif t=="compare":
            r1=fetch_records({"date_from":self.rpt_d1.get(),"date_to":self.rpt_d2.get()})
            r2=fetch_records({"date_from":self.rpt_d3.get(),"date_to":self.rpt_d4.get()})
            title=f"مقارنة: {self.rpt_d1.get()}→{self.rpt_d2.get()}  vs  {self.rpt_d3.get()}→{self.rpt_d4.get()}"
            rows=r1+r2; self._populate_rpt_tree(rows,title)
            self._draw_chart_compare(r1,r2,self.rpt_d1.get(),self.rpt_d2.get(),self.rpt_d3.get(),self.rpt_d4.get())

    def _populate_rpt_tree(self,rows,title):
        self._current_rpt_rows=rows; self._current_rpt_title=title
        for i in self.rpt_tree.get_children(): self.rpt_tree.delete(i)
        for r in rows:
            self.rpt_tree.insert("","end",values=(r[1],r[2],r[3],r[4],r[5],r[6],r[7],r[8]))
        tot=totals_row(rows) if rows else [0]*6
        for key,v in zip(["prod","mix","t1","t2","grv","fin"],tot):
            self.rpt_total_vars[key].set(f"{v:,}")
        self.rpt_summary_lbl.config(text=f"{title}   |   عدد السجلات: {len(rows)}")

    # ── Charts ──
    def _clear_chart(self):
        if self.chart_canvas:
            self.chart_canvas.get_tk_widget().destroy(); self.chart_canvas=None
        for w in self.chart_frame.winfo_children(): w.destroy()

    def _draw_chart_daily(self,rows,title):
        self._clear_chart()
        if not CHART_OK:
            tk.Label(self.chart_frame,text="📦 matplotlib غير مثبت\nشغّل: pip install matplotlib",
                     font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(expand=True); return
        if not rows:
            tk.Label(self.chart_frame,text="لا توجد بيانات للرسم",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(expand=True); return
        labels=["الإنتاج","الخلطات","خزان١","خزان٢","صرار","ناعمة"]
        vals=[sum(r[i] for r in rows) for i in [3,4,5,6,7,8]]
        clrs=["#F0A500","#3FB950","#58A6FF","#79C0FF","#E05C00","#A5D6FF"]
        fig,ax=plt.subplots(figsize=(4.5,4),facecolor=C["chart_bg"])
        ax.set_facecolor(C["panel"]); bars=ax.bar(labels,vals,color=clrs,width=0.6)
        for bar,v in zip(bars,vals): ax.text(bar.get_x()+bar.get_width()/2,bar.get_height()+max(vals)*0.01,f"{v:,}",ha="center",va="bottom",color=C["text"],fontsize=8)
        ax.set_title(title,color=C["accent"],fontsize=9,pad=8)
        ax.tick_params(colors=C["muted"],labelsize=8); ax.spines[:].set_color(C["border"])
        ax.yaxis.label.set_color(C["muted"]); plt.tight_layout()
        self.chart_canvas=FigureCanvasTkAgg(fig,master=self.chart_frame)
        self.chart_canvas.draw(); self.chart_canvas.get_tk_widget().pack(fill="both",expand=True)
        plt.close(fig)

    def _draw_chart_period(self,rows,title):
        self._clear_chart()
        if not CHART_OK:
            tk.Label(self.chart_frame,text="📦 matplotlib غير مثبت\nشغّل: pip install matplotlib",
                     font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(expand=True); return
        daily=fetch_daily_totals(rows[0][1] if rows else date.today().strftime("%Y-%m-%d"),
                                  rows[-1][1] if rows else date.today().strftime("%Y-%m-%d")) if rows else []
        if not daily:
            tk.Label(self.chart_frame,text="لا توجد بيانات كافية",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(expand=True); return
        dates=[r[0][-5:] for r in daily]; prod=[r[1] for r in daily]
        fig,ax=plt.subplots(figsize=(4.5,4),facecolor=C["chart_bg"])
        ax.set_facecolor(C["panel"]); ax.plot(dates,prod,color=C["accent"],linewidth=2,marker="o",markersize=5)
        ax.fill_between(range(len(dates)),prod,alpha=0.15,color=C["accent"])
        ax.set_xticks(range(len(dates))); ax.set_xticklabels(dates,rotation=45,ha="right",fontsize=7)
        ax.set_title("الإنتاج اليومي",color=C["accent"],fontsize=9,pad=8)
        ax.tick_params(colors=C["muted"],labelsize=8); ax.spines[:].set_color(C["border"]); plt.tight_layout()
        self.chart_canvas=FigureCanvasTkAgg(fig,master=self.chart_frame)
        self.chart_canvas.draw(); self.chart_canvas.get_tk_widget().pack(fill="both",expand=True)
        plt.close(fig)

    def _draw_chart_compare(self,r1,r2,d1,d2,d3,d4):
        self._clear_chart()
        if not CHART_OK:
            tk.Label(self.chart_frame,text="📦 matplotlib غير مثبت\nشغّل: pip install matplotlib",
                     font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(expand=True); return
        labels=["الإنتاج","الخلطات","خزان١","خزان٢","صرار","ناعمة"]
        vals1=[sum(r[i] for r in r1) for i in [3,4,5,6,7,8]] if r1 else [0]*6
        vals2=[sum(r[i] for r in r2) for i in [3,4,5,6,7,8]] if r2 else [0]*6
        x=range(len(labels)); w=0.35
        fig,ax=plt.subplots(figsize=(4.5,4),facecolor=C["chart_bg"])
        ax.set_facecolor(C["panel"])
        b1=ax.bar([i-w/2 for i in x],vals1,w,label=f"{d1[:10]}→{d2[:10]}",color=C["accent"],alpha=0.85)
        b2=ax.bar([i+w/2 for i in x],vals2,w,label=f"{d3[:10]}→{d4[:10]}",color=C["success"],alpha=0.85)
        ax.set_xticks(list(x)); ax.set_xticklabels(labels,fontsize=8,rotation=20)
        ax.legend(fontsize=7,facecolor=C["panel"],labelcolor=C["text"])
        ax.set_title("مقارنة الفترتين",color=C["accent"],fontsize=9,pad=8)
        ax.tick_params(colors=C["muted"],labelsize=8); ax.spines[:].set_color(C["border"]); plt.tight_layout()
        self.chart_canvas=FigureCanvasTkAgg(fig,master=self.chart_frame)
        self.chart_canvas.draw(); self.chart_canvas.get_tk_widget().pack(fill="both",expand=True)
        plt.close(fig)

    # ── Export actions ──
    def _export_excel(self):
        if not EXCEL_OK:
            messagebox.showerror("خطأ","مكتبة openpyxl غير مثبتة.\nشغّل: pip install openpyxl"); return
        if not self._current_rpt_rows: messagebox.showwarning("تنبيه","لا توجد بيانات. اضغط «عرض» أولاً"); return
        path=filedialog.asksaveasfilename(defaultextension=".xlsx",filetypes=[("Excel","*.xlsx")],
                                           initialfile=f"report_{date.today()}.xlsx")
        if not path: return
        try: export_excel(self._current_rpt_rows,self._current_rpt_title,path); messagebox.showinfo("تم",f"✅ تم حفظ:\n{path}")
        except Exception as e: messagebox.showerror("خطأ",str(e))

    def _export_pdf(self):
        if not PDF_OK:
            messagebox.showerror("خطأ","مكتبة reportlab غير مثبتة.\nشغّل: pip install reportlab"); return
        if not self._current_rpt_rows: messagebox.showwarning("تنبيه","لا توجد بيانات. اضغط «عرض» أولاً"); return
        path=filedialog.asksaveasfilename(defaultextension=".pdf",filetypes=[("PDF","*.pdf")],
                                           initialfile=f"report_{date.today()}.pdf")
        if not path: return
        try: export_pdf(self._current_rpt_rows,self._current_rpt_title,path); messagebox.showinfo("تم",f"✅ تم حفظ:\n{path}")
        except Exception as e: messagebox.showerror("خطأ",str(e))

    def _print_report(self):
        if not self._current_rpt_rows: messagebox.showwarning("تنبيه","لا توجد بيانات. اضغط «عرض» أولاً"); return
        import tempfile, subprocess, sys
        tmp=tempfile.mktemp(suffix=".pdf")
        if not PDF_OK:
            messagebox.showerror("خطأ","الطباعة تتطلب reportlab.\nشغّل: pip install reportlab"); return
        try:
            export_pdf(self._current_rpt_rows,self._current_rpt_title,tmp)
            if sys.platform=="win32": os.startfile(tmp,"print")
            else: subprocess.run(["lpr",tmp])
            messagebox.showinfo("طباعة","✅ تم إرسال التقرير للطابعة")
        except Exception as e: messagebox.showerror("خطأ",str(e))

    # ══ WhatsApp Tab ══════════════════════════════════════════════════════════
    def _build_whatsapp_tab(self):
        root=self.tab_whatsapp
        if not PYWHATKIT_OK:
            banner=tk.Frame(root,bg="#3A1A00",pady=10); banner.pack(fill="x",padx=18,pady=(14,0))
            tk.Label(banner,text="⚠️  مكتبة pywhatkit غير مثبتة.  شغّل:  pip install pywhatkit",font=("Courier",11),bg="#3A1A00",fg=C["accent"]).pack()
        card=tk.Frame(root,bg=C["surface"],padx=30,pady=24); card.pack(padx=40,pady=20,fill="x")
        tk.Label(card,text="💬  إعدادات إرسال واتساب",font=self.f_header,bg=C["surface"],fg=C["whatsapp"]).grid(row=0,column=0,columnspan=4,sticky="e",pady=(0,14))
        tk.Label(card,text="أرقام الهاتف (مفصولة بفاصلة):",font=self.f_label,bg=C["surface"],fg=C["muted"]).grid(row=1,column=0,columnspan=4,sticky="e",pady=(0,4))
        tk.Label(card,text="مثال: +970591234567, +970591234568",font=self.f_small,bg=C["surface"],fg=C["border"]).grid(row=2,column=0,columnspan=4,sticky="e",pady=(0,6))
        self.wa_phones_var=tk.StringVar(value=self.wa_settings.get("phones",""))
        tk.Entry(card,textvariable=self.wa_phones_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",width=50,justify="right").grid(row=3,column=0,columnspan=4,sticky="ew",ipady=6,pady=(0,14))
        tk.Label(card,text="وقت الإرسال التلقائي:",font=self.f_label,bg=C["surface"],fg=C["muted"]).grid(row=4,column=3,sticky="e",pady=4)
        self.wa_hour_var=tk.StringVar(value=str(self.wa_settings.get("send_hour",17)).zfill(2))
        self.wa_min_var=tk.StringVar(value=str(self.wa_settings.get("send_minute",0)).zfill(2))
        tf=tk.Frame(card,bg=C["surface"]); tf.grid(row=4,column=0,columnspan=3,sticky="w",pady=4)
        tk.Label(tf,text="الساعة:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(0,4))
        ttk.Combobox(tf,textvariable=self.wa_hour_var,values=[str(h).zfill(2) for h in range(24)],width=4,font=self.f_label,state="readonly").pack(side="right",padx=4)
        tk.Label(tf,text="الدقيقة:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(10,4))
        ttk.Combobox(tf,textvariable=self.wa_min_var,values=[str(m).zfill(2) for m in range(0,60,5)],width=4,font=self.f_label,state="readonly").pack(side="right",padx=4)
        self.wa_auto_var=tk.BooleanVar(value=self.wa_settings.get("auto_send",False))
        tk.Checkbutton(card,text="تفعيل الإرسال التلقائي اليومي",variable=self.wa_auto_var,bg=C["surface"],fg=C["text"],selectcolor=C["panel"],activebackground=C["surface"],font=self.f_label).grid(row=5,column=0,columnspan=4,sticky="e",pady=10)
        bf=tk.Frame(card,bg=C["surface"]); bf.grid(row=6,column=0,columnspan=4,pady=6)
        self._btn(bf,"💾 حفظ الإعدادات",self._save_wa_settings,C["accent"]).pack(side="right",padx=8)
        self._btn(bf,"📲 إرسال الآن",self._send_wa_now,C["whatsapp"]).pack(side="right",padx=8)
        self._btn(bf,"👁 معاينة الرسالة",self._preview_message,C["muted"]).pack(side="right",padx=8)
        tk.Label(root,text="سجل الإرسال:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(anchor="e",padx=22,pady=(12,2))
        lf=tk.Frame(root,bg=C["bg"]); lf.pack(fill="both",expand=True,padx=18,pady=(0,14))
        self.wa_log=tk.Text(lf,font=("Courier",10),bg=C["panel"],fg=C["text"],relief="flat",state="disabled",wrap="word",height=10)
        lvsb=ttk.Scrollbar(lf,orient="vertical",command=self.wa_log.yview); self.wa_log.configure(yscrollcommand=lvsb.set)
        lvsb.pack(side="right",fill="y"); self.wa_log.pack(fill="both",expand=True)
        self._refresh_wa_status_label()

    # ══ WhatsApp logic ════════════════════════════════════════════════════════
    def _save_wa_settings(self):
        save_wa_settings(self.wa_phones_var.get().strip(),int(self.wa_hour_var.get()),int(self.wa_min_var.get()),self.wa_auto_var.get())
        self.wa_settings=load_wa_settings(); self._refresh_wa_status_label()
        messagebox.showinfo("تم","✅ تم حفظ إعدادات واتساب")

    def _preview_message(self):
        rows=fetch_today_summary(); msg=build_daily_message(rows)
        win=tk.Toplevel(self); win.title("معاينة الرسالة"); win.configure(bg=C["surface"]); win.geometry("480x400")
        tk.Label(win,text="📋 معاينة رسالة اليوم",font=self.f_header,bg=C["surface"],fg=C["whatsapp"]).pack(pady=10)
        txt=tk.Text(win,font=("Tahoma",12),bg=C["panel"],fg=C["text"],relief="flat",wrap="word",padx=12,pady=8)
        txt.pack(fill="both",expand=True,padx=14,pady=(0,14)); txt.insert("end",msg); txt.config(state="disabled")

    def _send_wa_now(self):
        if not PYWHATKIT_OK: messagebox.showerror("خطأ","مكتبة pywhatkit غير مثبتة.\nشغّل: pip install pywhatkit"); return
        phones_raw=self.wa_phones_var.get().strip()
        if not phones_raw: messagebox.showerror("خطأ","الرجاء إدخال رقم هاتف في تبويب واتساب"); return
        phones=[p.strip() for p in phones_raw.split(",") if p.strip()]
        rows=fetch_today_summary(); msg=build_daily_message(rows)
        threading.Thread(target=self._do_send_whatsapp,args=(phones,msg),daemon=True).start()

    def _do_send_whatsapp(self,phones,msg):
        success=0
        for phone in phones:
            try: pwk.sendwhatmsg_instantly(phone,msg,wait_time=12,tab_close=True); self._log_wa(f"✅ أُرسلت إلى {phone}"); success+=1; time.sleep(8)
            except Exception as e: self._log_wa(f"❌ فشل {phone}: {e}")
        if success: mark_wa_sent(date.today().strftime("%Y-%m-%d")); self.after(0,lambda: messagebox.showinfo("واتساب",f"✅ تم الإرسال إلى {success} رقم"))
        self.after(0,self._refresh_wa_status_label)

    def _log_wa(self,text):
        line=f"[{datetime.now().strftime('%H:%M:%S')}]  {text}\n"
        def _a(): self.wa_log.config(state="normal"); self.wa_log.insert("end",line); self.wa_log.see("end"); self.wa_log.config(state="disabled")
        self.after(0,_a)

    def _refresh_wa_status_label(self):
        s=self.wa_settings=load_wa_settings()
        if s["auto_send"]: self.wa_status_lbl.config(text=f"📲 واتساب: {s['send_hour']:02d}:{s['send_minute']:02d}",fg=C["whatsapp"])
        else: self.wa_status_lbl.config(text="",fg=C["whatsapp"])

    def _start_wa_scheduler(self):
        def loop():
            while self.wa_scheduler_running:
                time.sleep(30)
                try:
                    s=load_wa_settings(); now=datetime.now(); today=now.strftime("%Y-%m-%d")
                    if s["auto_send"] and now.hour==s["send_hour"] and now.minute==s["send_minute"] and s["last_sent"]!=today:
                        phones=[p.strip() for p in s["phones"].split(",") if p.strip()]
                        if phones and PYWHATKIT_OK:
                            self._log_wa("⏰ إرسال تلقائي..."); self._do_send_whatsapp(phones,build_daily_message(fetch_today_summary()))
                except Exception as e: self._log_wa(f"⚠️ خطأ مجدول: {e}")
        threading.Thread(target=loop,daemon=True).start()

    # ══ Dashboard Tab ═════════════════════════════════════════════════════════
    def _build_dashboard_tab(self):
        root=self.tab_dashboard
        hdr=tk.Frame(root,bg=C["surface"],pady=12); hdr.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(hdr,text="📊 لوحة المؤشرات — حالة الإنتاج الآن",
                 font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(side="right",padx=14)
        self.dash_status_var=tk.StringVar(value="—")
        tk.Label(hdr,textvariable=self.dash_status_var,font=self.f_small,
                 bg=C["surface"],fg=C["muted"]).pack(side="right",padx=6)
        tk.Button(hdr,text="🔄 تحديث",command=self._refresh_dashboard,font=self.f_small,
                  bg=C["accent"],fg=C["bg"],relief="flat",padx=10,pady=4,cursor="hand2").pack(side="left",padx=14)
        tk.Button(hdr,text="📥 قراءة PLC الآن",command=self._dash_read_plc_now,font=self.f_small,
                  bg=C["accent2"],fg=C["bg"],relief="flat",padx=10,pady=4,cursor="hand2").pack(side="left",padx=4)

        # ── KPI storage ──
        self.kpi_vars={}
        self.kpi_subs={}

        # ── Row 1: LIVE PLC values ──
        live_lbl=tk.Label(root,text="  ⚡ قراءات حيّة من PLC",font=self.f_header,
                          bg=C["bg"],fg=C["accent"],anchor="e")
        live_lbl.pack(fill="x",padx=22,pady=(16,4))
        live_fr=tk.Frame(root,bg=C["bg"]); live_fr.pack(fill="x",padx=18)
        live_cards=[
            ("live_prod","🧱","الإنتاج الحالي","D448"),
            ("live_mix","🔢","عدد الخلطات","D580"),
            ("live_t1","🏗","خزان ١","D432"),
            ("live_t2","🏗","خزان ٢","D446"),
            ("live_grv","⛰","الصرار","D600"),
            ("live_fine","🌾","الناعمة","D602"),
        ]
        for i,(k,icon,lbl,reg) in enumerate(live_cards):
            self._dash_card(live_fr,k,icon,lbl,reg,i,6)

        # ── Row 2: Today analytics (from DB) ──
        a_lbl=tk.Label(root,text="  📈 تحليلات اليوم (من السجلات المحفوظة)",font=self.f_header,
                       bg=C["bg"],fg=C["accent"],anchor="e")
        a_lbl.pack(fill="x",padx=22,pady=(16,4))
        a_fr=tk.Frame(root,bg=C["bg"]); a_fr.pack(fill="x",padx=18)
        a_cards=[
            ("prod_today","📦","إنتاج اليوم (محفوظ)","قطعة"),
            ("rate_hour","⚡","المعدل/ساعة","بناءً على الإنتاج المحفوظ"),
            ("projected","🎯","توقّع نهاية اليوم","قطعة"),
            ("mixes_today","🔢","خلطات اليوم","محفوظة"),
            ("cement_per_mix","⚖","أسمنت/خلطة","متوسط"),
            ("current_shift","👷","الوردية الحالية","الآن"),
        ]
        for i,(k,icon,lbl,sub) in enumerate(a_cards):
            self._dash_card(a_fr,k,icon,lbl,sub,i,6)

        # ── Row 3: Forecast + alerts ──
        f_lbl=tk.Label(root,text="  🏗 مخزون الأسمنت والتنبيهات",font=self.f_header,
                       bg=C["bg"],fg=C["accent"],anchor="e")
        f_lbl.pack(fill="x",padx=22,pady=(16,4))
        f_fr=tk.Frame(root,bg=C["bg"]); f_fr.pack(fill="x",padx=18)
        f_cards=[
            ("cement_balance","🏗","رصيد الأسمنت (المخزون)","من تبويب المخزون"),
            ("cement_days","⏳","الأيام المتبقية","تقدير بمتوسط 7 أيام"),
            ("active_alerts","🔔","تنبيهات غير مُقرّة","تابعها في تبويب التنبيهات"),
        ]
        for i,(k,icon,lbl,sub) in enumerate(f_cards):
            self._dash_card(f_fr,k,icon,lbl,sub,i,3)

        # ── Recent alerts banner ──
        al_frame=tk.LabelFrame(root,text=" آخر التنبيهات ",font=self.f_header,
                               bg=C["bg"],fg=C["text"],labelanchor="ne",bd=1)
        al_frame.pack(fill="both",expand=True,padx=18,pady=12)
        self.dash_alerts=tk.Text(al_frame,height=6,bg=C["panel"],fg=C["text"],
                                 font=self.f_label,relief="flat",wrap="word",state="disabled")
        self.dash_alerts.pack(fill="both",expand=True,padx=8,pady=8)
        self._refresh_dashboard()

    def _dash_card(self,parent,key,icon,label,sub,col,total_cols):
        card=tk.Frame(parent,bg=C["surface"],padx=14,pady=12)
        card.grid(row=0,column=col,sticky="nsew",padx=6,pady=6)
        parent.columnconfigure(col,weight=1)
        tk.Label(card,text=f"{icon}  {label}",font=self.f_small,bg=C["surface"],fg=C["muted"],
                 anchor="e").pack(fill="x")
        var=tk.StringVar(value="—")
        self.kpi_vars[key]=var
        tk.Label(card,textvariable=var,font=("Tahoma",20,"bold"),
                 bg=C["surface"],fg=C["accent"],anchor="e").pack(fill="x",pady=(2,0))
        sub_var=tk.StringVar(value=sub)
        self.kpi_subs[key]=sub_var
        tk.Label(card,textvariable=sub_var,font=self.f_small,bg=C["surface"],fg=C["muted"],
                 anchor="e").pack(fill="x")

    def _dash_read_plc_now(self):
        """Manual PLC read button on dashboard."""
        if not self.plc.connected:
            toast(self,"غير متصل بـ PLC — اذهب للمراقبة واتصل أولاً","warn"); return
        def _do():
            try:
                data=self.plc.read_all()
                tanks=self.plc.read_tank_balances()
                self.after(0,self._apply_plc_data,data,tanks)
            except Exception as e:
                LOG.warning(f"dash PLC read: {e}")
                self.after(0,lambda: toast(self,f"فشل القراءة: {e}","danger"))
        threading.Thread(target=_do,daemon=True).start()

    def _safe_set(self,key,text):
        """Safely set a KPI variable; no-op if widget not built yet."""
        try:
            if key in self.kpi_vars: self.kpi_vars[key].set(text)
        except Exception: pass

    def _refresh_dashboard(self):
        # LIVE values — from last PLC snapshot if we have it
        try:
            plc=self._plc_last or {}
            def fmt(v):
                try: return f"{int(v):,}"
                except Exception: return "—"
            self._safe_set("live_prod",fmt(plc.get("production_qty"))  if "production_qty"  in plc else "—")
            self._safe_set("live_mix", fmt(plc.get("mix_count"))       if "mix_count"       in plc else "—")
            self._safe_set("live_t1",  fmt(plc.get("cement_tank1"))    if "cement_tank1"    in plc else "—")
            self._safe_set("live_t2",  fmt(plc.get("cement_tank2"))    if "cement_tank2"    in plc else "—")
            self._safe_set("live_grv", fmt(plc.get("gravel"))          if "gravel"          in plc else "—")
            self._safe_set("live_fine",fmt(plc.get("fine_material"))   if "fine_material"   in plc else "—")
            # Status line
            if self._plc_last_ts:
                age=(datetime.now()-self._plc_last_ts).seconds
                self.dash_status_var.set(f"آخر قراءة PLC: قبل {age} ثانية")
            else:
                self.dash_status_var.set("لم تُقرأ PLC بعد — استخدم زر 'قراءة PLC الآن'")
        except Exception as e:
            LOG.warning(f"dash live: {e}")

        # ANALYTICS — from DB (always safe)
        try:
            tp,rate,proj=Forecast.today_projection()
            self._safe_set("prod_today",f"{int(tp or 0):,}")
            self._safe_set("rate_hour",f"{(rate or 0):,.0f}")
            self._safe_set("projected",f"{int(proj or 0):,}")
            rows=fetch_today_summary() or []
            mx=sum((r[4] or 0) for r in rows)
            self._safe_set("mixes_today",f"{mx:,}")
            ct=sum(((r[5] or 0)+(r[6] or 0)) for r in rows)
            cpm=(ct/mx) if mx else 0
            self._safe_set("cement_per_mix",f"{cpm:,.1f}")
            self._safe_set("current_shift",current_shift() or "—")
        except Exception as e:
            LOG.error(f"dashboard analytics: {e}\n{traceback.format_exc()}")

        # FORECAST / ALERTS
        try:
            info=get_cement_balance() or {}
            bal=info.get("balance") or 0
            thresh=info.get("threshold") or 0
            unit=info.get("unit") or ""
            self._safe_set("cement_balance",f"{bal:,.0f} {unit}")
            if bal<thresh:
                self.kpi_subs["cement_balance"].set("🔴 دون الحد الأدنى")
            else:
                self.kpi_subs["cement_balance"].set("🟢 مستوى آمن")
            days=Forecast.days_until_cement_empty()
            self._safe_set("cement_days","—" if days is None else f"{days} يوم")
            if days is not None and days<=3:
                self.kpi_subs["cement_days"].set("⚠️ يحتاج تعبئة قريبة")
            else:
                self.kpi_subs["cement_days"].set("تقدير بمتوسط 7 أيام")
            active=len(fetch_alerts(limit=500,only_unack=True))
            self._safe_set("active_alerts",f"{active}")
        except Exception as e:
            LOG.warning(f"dash forecast: {e}")

        # Recent alerts text block
        try:
            if hasattr(self,"dash_alerts"):
                self.dash_alerts.config(state="normal")
                self.dash_alerts.delete("1.0","end")
                alerts=fetch_alerts(limit=8)
                if not alerts:
                    self.dash_alerts.insert("end","لا توجد تنبيهات حالياً. ✅\n")
                else:
                    for (aid,at,sev,title,msg,ack,ts) in alerts:
                        icon={"danger":"🔴","warn":"🟡","info":"🔵"}.get(sev,"⚪")
                        mark=" (مُقرّ)" if ack else ""
                        self.dash_alerts.insert("end",f"{icon} [{ts}] {title}{mark}\n    {msg}\n\n")
                self.dash_alerts.config(state="disabled")
        except Exception as e:
            LOG.warning(f"dash alerts text: {e}")

    def _periodic_dashboard_refresh(self):
        try: self._refresh_dashboard()
        finally:
            try: self.after(5_000,self._periodic_dashboard_refresh)
            except Exception: pass

    # ══ Shifts & Operators Tab ════════════════════════════════════════════════
    def _build_shifts_tab(self):
        root=self.tab_shifts
        top=tk.Frame(root,bg=C["surface"],pady=8); top.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(top,text="من:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.sh_from=tk.StringVar(value=(date.today()-timedelta(days=6)).strftime("%Y-%m-%d"))
        tk.Entry(top,textvariable=self.sh_from,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=12,justify="center").pack(side="right",padx=4,ipady=3)
        tk.Label(top,text="إلى:",font=self.f_label,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(6,4))
        self.sh_to=tk.StringVar(value=date.today().strftime("%Y-%m-%d"))
        tk.Entry(top,textvariable=self.sh_to,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=12,justify="center").pack(side="right",padx=4,ipady=3)
        self._btn(top,"📊 تحديث",self._refresh_shifts,C["accent"]).pack(side="right",padx=8)
        # Two panels side by side
        body=tk.Frame(root,bg=C["bg"]); body.pack(fill="both",expand=True,padx=18,pady=10)
        # Shifts
        sf=tk.LabelFrame(body,text=" إحصائيات الورديات ",font=self.f_header,
                          bg=C["bg"],fg=C["text"],labelanchor="ne")
        sf.pack(side="right",fill="both",expand=True,padx=(4,0))
        cols=("shift","prod","mix","recs")
        self.sh_tree=ttk.Treeview(sf,columns=cols,show="headings",height=8)
        for c,t in zip(cols,["الوردية","الإنتاج","الخلطات","السجلات"]):
            self.sh_tree.heading(c,text=t); self.sh_tree.column(c,anchor="center",width=110)
        self.sh_tree.pack(fill="both",expand=True,padx=6,pady=6)
        # Operators
        of=tk.LabelFrame(body,text=" أداء المشغلين ",font=self.f_header,
                          bg=C["bg"],fg=C["text"],labelanchor="ne")
        of.pack(side="right",fill="both",expand=True,padx=(0,4))
        self.op_tree=ttk.Treeview(of,columns=cols,show="headings",height=8)
        for c,t in zip(cols,["المشغل","الإنتاج","الخلطات","السجلات"]):
            self.op_tree.heading(c,text=t); self.op_tree.column(c,anchor="center",width=110)
        self.op_tree.pack(fill="both",expand=True,padx=6,pady=6)
        # Manage operators
        mg=tk.LabelFrame(root,text=" إدارة المشغلين ",font=self.f_header,
                          bg=C["bg"],fg=C["text"],labelanchor="ne")
        mg.pack(fill="x",padx=18,pady=(4,14))
        row=tk.Frame(mg,bg=C["bg"]); row.pack(fill="x",padx=6,pady=6)
        self.op_new_name=tk.StringVar(); self.op_new_phone=tk.StringVar()
        tk.Label(row,text="اسم المشغل:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=4)
        tk.Entry(row,textvariable=self.op_new_name,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=18).pack(side="right",padx=4,ipady=3)
        tk.Label(row,text="الهاتف (اختياري):",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=4)
        tk.Entry(row,textvariable=self.op_new_phone,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=16).pack(side="right",padx=4,ipady=3)
        self._btn(row,"➕ إضافة",self._add_operator_action,C["success"]).pack(side="right",padx=4)
        self.op_list_lbl=tk.Label(mg,text="",font=self.f_small,bg=C["bg"],fg=C["muted"],justify="right",anchor="e")
        self.op_list_lbl.pack(fill="x",padx=10,pady=(0,8))
        self._refresh_shifts()
        self._refresh_operators_list()

    def _refresh_shifts(self):
        d1=self.sh_from.get().strip(); d2=self.sh_to.get().strip()
        for i in self.sh_tree.get_children(): self.sh_tree.delete(i)
        for i in self.op_tree.get_children(): self.op_tree.delete(i)
        try:
            for sh,pr,mx,n in fetch_shift_totals(d1,d2):
                self.sh_tree.insert("","end",values=(sh,f"{(pr or 0):,}",f"{(mx or 0):,}",n))
            for op,pr,mx,n in fetch_operator_totals(d1,d2):
                self.op_tree.insert("","end",values=(op,f"{(pr or 0):,}",f"{(mx or 0):,}",n))
        except Exception as e:
            LOG.error(f"shifts refresh: {e}"); toast(self,"فشل تحميل البيانات","danger")

    def _refresh_operators_list(self):
        try:
            ops=list_operators(active_only=False)
            if not ops: self.op_list_lbl.config(text="لا يوجد مشغلون مضافون بعد."); return
            parts=[]
            for (_,name,phone,active) in ops:
                mark="🟢" if active else "⚪"
                parts.append(f"{mark} {name}" + (f" ({phone})" if phone else ""))
            self.op_list_lbl.config(text=" · ".join(parts))
        except Exception as e:
            LOG.warning(f"operators list: {e}")

    def _add_operator_action(self):
        name=self.op_new_name.get().strip(); phone=self.op_new_phone.get().strip()
        if not name:
            toast(self,"يرجى إدخال اسم المشغل","warn"); return
        if add_operator(name,phone):
            toast(self,f"أُضيف المشغل: {name}","success")
            self.op_new_name.set(""); self.op_new_phone.set("")
            self._refresh_operators_list()
            # Refresh combobox if present
            if hasattr(self,"operator_cb"):
                try:
                    names=[r[1] for r in list_operators()]
                    self.operator_cb["values"]=[""]+names
                except Exception: pass
        else:
            toast(self,"الاسم موجود مسبقاً","warn")

    # ══ Alerts Tab ════════════════════════════════════════════════════════════
    def _build_alerts_tab(self):
        root=self.tab_alerts
        top=tk.Frame(root,bg=C["surface"],pady=8); top.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(top,text="🔔 سجل التنبيهات الذكية",font=self.f_header,
                 bg=C["surface"],fg=C["accent"]).pack(side="right",padx=14)
        self.alerts_only_unack=tk.BooleanVar(value=False)
        tk.Checkbutton(top,text="عرض غير المُقرّة فقط",variable=self.alerts_only_unack,
                       command=self._refresh_alerts_list,bg=C["surface"],fg=C["text"],
                       selectcolor=C["panel"],activebackground=C["surface"],font=self.f_small).pack(side="right",padx=8)
        self._btn(top,"🔄 تحديث",self._refresh_alerts_list,C["accent"]).pack(side="left",padx=6)
        self._btn(top,"✅ تعليم الكل كمُقرّ",self._ack_all,C["success"]).pack(side="left",padx=6)
        self._btn(top,"🧪 فحص الآن",self._run_alert_checks,C["accent2"]).pack(side="left",padx=6)
        cols=("id","ts","sev","type","title","ack")
        self.alerts_tree=ttk.Treeview(root,columns=cols,show="headings",height=18)
        titles=["#","التاريخ/الوقت","الخطورة","النوع","العنوان","الحالة"]
        widths=[50,150,90,130,360,90]
        for c,t,w in zip(cols,titles,widths):
            self.alerts_tree.heading(c,text=t); self.alerts_tree.column(c,anchor="center",width=w)
        self.alerts_tree.pack(fill="both",expand=True,padx=18,pady=10)
        self.alerts_tree.bind("<Double-1>",lambda e: self._ack_selected_alert())
        self._refresh_alerts_list()

    def _refresh_alerts_list(self):
        for i in self.alerts_tree.get_children(): self.alerts_tree.delete(i)
        try:
            rows=fetch_alerts(limit=300,only_unack=self.alerts_only_unack.get())
            sev_map={"danger":"🔴 حرج","warn":"🟡 تحذير","info":"🔵 معلومة"}
            for (aid,at,sev,title,msg,ack,ts) in rows:
                self.alerts_tree.insert("","end",iid=str(aid),
                    values=(aid,ts,sev_map.get(sev,sev),at,title,"✅ مُقرّ" if ack else "— جديد"))
        except Exception as e:
            LOG.error(f"alerts list: {e}")

    def _ack_selected_alert(self):
        sel=self.alerts_tree.selection()
        if not sel: return
        try:
            ack_alert(int(sel[0])); self._refresh_alerts_list()
            toast(self,"تم تعليم التنبيه كمُقرّ","success")
        except Exception as e:
            LOG.warning(f"ack: {e}")

    def _ack_all(self):
        try:
            ack_all_alerts(); self._refresh_alerts_list()
            toast(self,"تم تعليم كل التنبيهات كمُقرّة","success")
        except Exception as e: LOG.warning(f"ack_all: {e}")

    def _run_alert_checks(self):
        threading.Thread(target=self._alert_check_worker,daemon=True).start()

    def _alert_check_worker(self):
        try:
            self.alert_engine.evaluate()
            self.after(0,self._refresh_alerts_list)
            self.after(0,self._refresh_dashboard)
            self.after(0,lambda: toast(self,"انتهى فحص التنبيهات","info"))
        except Exception as e:
            LOG.error(f"alert eval: {e}")

    # ══ Settings Tab ══════════════════════════════════════════════════════════
    def _build_settings_tab(self):
        root=self.tab_settings
        # LLM Settings
        llm_fr=tk.LabelFrame(root,text=" إعدادات المساعد الذكي (LLM) ",font=self.f_header,
                              bg=C["bg"],fg=C["accent"],labelanchor="ne")
        llm_fr.pack(fill="x",padx=18,pady=(14,8))
        g=tk.Frame(llm_fr,bg=C["bg"]); g.pack(fill="x",padx=10,pady=10)
        tk.Label(g,text="المزوّد:",font=self.f_label,bg=C["bg"],fg=C["muted"]).grid(row=0,column=3,padx=6,sticky="e")
        self.llm_provider_var=tk.StringVar(value=get_setting("llm_provider",""))
        prov_cb=ttk.Combobox(g,textvariable=self.llm_provider_var,
                              values=["","openai","anthropic","gemini","ollama"],
                              width=15,state="readonly",font=self.f_label)
        prov_cb.grid(row=0,column=2,padx=6,sticky="ew")
        tk.Label(g,text="الموديل:",font=self.f_label,bg=C["bg"],fg=C["muted"]).grid(row=0,column=1,padx=6,sticky="e")
        self.llm_model_var=tk.StringVar(value=get_setting("llm_model",""))
        tk.Entry(g,textvariable=self.llm_model_var,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=20).grid(row=0,column=0,padx=6,ipady=3,sticky="ew")
        tk.Label(g,text="مفتاح API:",font=self.f_label,bg=C["bg"],fg=C["muted"]).grid(row=1,column=3,padx=6,sticky="e")
        self.llm_key_var=tk.StringVar(value=("•"*12) if get_setting_secret("llm_api_key") else "")
        self._llm_key_changed=False
        def _on_key_edit(*_): self._llm_key_changed=True
        self.llm_key_var.trace_add("write",_on_key_edit)
        tk.Entry(g,textvariable=self.llm_key_var,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=40,show="•").grid(row=1,column=0,columnspan=3,padx=6,ipady=3,sticky="ew")
        tk.Label(g,text="Base URL (اختياري):",font=self.f_label,bg=C["bg"],fg=C["muted"]).grid(row=2,column=3,padx=6,sticky="e")
        self.llm_base_var=tk.StringVar(value=get_setting("llm_base_url",""))
        tk.Entry(g,textvariable=self.llm_base_var,font=self.f_label,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=40).grid(row=2,column=0,columnspan=3,padx=6,ipady=3,sticky="ew")
        for col in range(4): g.columnconfigure(col,weight=1)
        bf=tk.Frame(llm_fr,bg=C["bg"]); bf.pack(fill="x",padx=10,pady=(0,10))
        self._btn(bf,"💾 حفظ إعدادات LLM",self._save_llm_settings,C["success"]).pack(side="right",padx=4)
        self._btn(bf,"🧪 اختبار الاتصال",self._test_llm,C["accent"]).pack(side="right",padx=4)
        hint=("تلميحات موديلات: openai: gpt-4o-mini | anthropic: claude-3-5-sonnet-latest | "
              "gemini: gemini-1.5-flash | ollama: llama3\n"
              "إذا لم تُعبَأ هذه الإعدادات، يعمل المساعد بالوضع القديم (قواعد ثابتة).")
        tk.Label(llm_fr,text=hint,font=self.f_small,bg=C["bg"],fg=C["muted"],justify="right",anchor="e").pack(fill="x",padx=10,pady=(0,10))

        # Theme
        th_fr=tk.LabelFrame(root,text=" المظهر ",font=self.f_header,
                             bg=C["bg"],fg=C["accent"],labelanchor="ne")
        th_fr.pack(fill="x",padx=18,pady=8)
        trow=tk.Frame(th_fr,bg=C["bg"]); trow.pack(fill="x",padx=10,pady=10)
        self.theme_var=tk.StringVar(value=get_setting("theme","dark"))
        tk.Label(trow,text="الوضع:",font=self.f_label,bg=C["bg"],fg=C["muted"]).pack(side="right",padx=6)
        for v,t in [("dark","🌙 داكن"),("light","☀ فاتح")]:
            tk.Radiobutton(trow,text=t,variable=self.theme_var,value=v,
                           bg=C["bg"],fg=C["text"],selectcolor=C["panel"],
                           activebackground=C["bg"],font=self.f_label,
                           command=self._apply_theme).pack(side="right",padx=8)
        tk.Label(th_fr,text=("sv_ttk غير متوفرة — تجاهل هذا التبديل." if not SVTTK_OK else ""),
                 font=self.f_small,bg=C["bg"],fg=C["danger"] if not SVTTK_OK else C["muted"]).pack(padx=10,pady=(0,8))

        # Backups
        bk_fr=tk.LabelFrame(root,text=" النسخ الاحتياطية ",font=self.f_header,
                             bg=C["bg"],fg=C["accent"],labelanchor="ne")
        bk_fr.pack(fill="both",expand=True,padx=18,pady=(8,14))
        brow=tk.Frame(bk_fr,bg=C["bg"]); brow.pack(fill="x",padx=10,pady=10)
        self._btn(brow,"💾 نسخة احتياطية الآن",self._action_backup_now,C["accent"]).pack(side="right",padx=4)
        self._btn(brow,"♻ استعادة من ملف",self._action_restore_browse,C["accent2"]).pack(side="right",padx=4)
        self._btn(brow,"🔄 تحديث القائمة",self._refresh_backups_list,C["muted"]).pack(side="right",padx=4)
        cols=("file","size","ts")
        self.backups_tree=ttk.Treeview(bk_fr,columns=cols,show="headings",height=10)
        for c,t,w in zip(cols,["الملف","الحجم","التاريخ"],[380,110,160]):
            self.backups_tree.heading(c,text=t); self.backups_tree.column(c,anchor="center",width=w)
        self.backups_tree.pack(fill="both",expand=True,padx=10,pady=(0,10))
        self._refresh_backups_list()

    def _save_llm_settings(self):
        set_setting("llm_provider",self.llm_provider_var.get().strip())
        set_setting("llm_model",self.llm_model_var.get().strip())
        set_setting("llm_base_url",self.llm_base_var.get().strip())
        if self._llm_key_changed:
            val=self.llm_key_var.get().strip()
            if val and not set(val)<= {"•"}:
                set_setting_secret("llm_api_key",val)
        self._llm_key_changed=False
        # mask displayed key
        self.llm_key_var.set("•"*12 if get_setting_secret("llm_api_key") else "")
        toast(self,"تم حفظ إعدادات LLM","success")
        LOG.info("LLM settings saved")

    def _test_llm(self):
        def worker():
            try:
                agent=LLMAgent(fallback=SmartAgent())
                if not agent.is_configured():
                    self.after(0,lambda: toast(self,"المزوّد غير مُعدّ بعد","warn")); return
                resp=agent.process("اختبار اتصال: قل 'مرحباً' فقط.")
                self.after(0,lambda: messagebox.showinfo("اختبار LLM",resp[:500]))
            except Exception as e:
                self.after(0,lambda: messagebox.showerror("اختبار LLM",str(e)))
        threading.Thread(target=worker,daemon=True).start()

    def _apply_theme(self):
        mode=self.theme_var.get()
        set_setting("theme",mode)
        if SVTTK_OK:
            try: sv_ttk.set_theme(mode)
            except Exception as e: LOG.warning(f"theme: {e}")

    def _refresh_backups_list(self):
        for i in self.backups_tree.get_children(): self.backups_tree.delete(i)
        for f in list_backups():
            try:
                st=os.stat(f); size=f"{st.st_size/1024:.1f} KB"
                ts=datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
                self.backups_tree.insert("","end",values=(os.path.basename(f),size,ts),tags=(f,))
            except Exception: pass

    def _action_backup_now(self):
        path=make_backup()
        if path: toast(self,f"تم إنشاء نسخة احتياطية","success"); self._refresh_backups_list()
        else: toast(self,"فشل إنشاء النسخة","danger")

    def _action_restore_browse(self):
        sel=self.backups_tree.selection()
        path=None
        if sel:
            tags=self.backups_tree.item(sel[0],"tags")
            if tags: path=tags[0]
        if not path:
            path=filedialog.askopenfilename(title="اختر نسخة احتياطية",
                initialdir=BACKUP_DIR,filetypes=[("SQLite DB","*.db")])
        if not path: return
        if not messagebox.askyesno("تأكيد الاستعادة",
            f"هل تريد استبدال قاعدة البيانات الحالية بهذا الملف؟\n{path}\n\n"
            "سيتم حفظ نسخة احتياطية من الحالة الحالية قبل الاستبدال."): return
        if restore_backup(path):
            toast(self,"تمت الاستعادة — يُنصح بإعادة تشغيل البرنامج","success")
            messagebox.showinfo("استعادة","تمت الاستعادة بنجاح. الرجاء إعادة تشغيل البرنامج.")
        else:
            toast(self,"فشلت الاستعادة","danger")

    # ══ Schedulers (backup + alerts) ══════════════════════════════════════════
    def _start_backup_scheduler(self):
        """Create a daily backup once per calendar day at first tick after startup."""
        def loop():
            while self.backup_scheduler_running:
                try:
                    last=get_setting("last_backup_date","")
                    today=date.today().strftime("%Y-%m-%d")
                    if last!=today:
                        if make_backup():
                            set_setting("last_backup_date",today)
                            LOG.info("Daily auto-backup completed")
                except Exception as e: LOG.warning(f"backup sched: {e}")
                for _ in range(60):
                    if not self.backup_scheduler_running: return
                    time.sleep(60)
        threading.Thread(target=loop,daemon=True).start()

    def _start_alerts_scheduler(self):
        """Evaluate alert rules every 5 minutes."""
        def loop():
            while self.alerts_scheduler_running:
                try: self.alert_engine.evaluate()
                except Exception as e: LOG.warning(f"alerts sched: {e}")
                for _ in range(300):
                    if not self.alerts_scheduler_running: return
                    time.sleep(1)
        threading.Thread(target=loop,daemon=True).start()

    # ══ Shared helpers ════════════════════════════════════════════════════════
    def _btn(self,parent,text,cmd,color):
        return tk.Button(parent,text=text,command=cmd,font=self.f_btn,bg=color,
                         fg=C["bg"] if color not in (C["muted"],) else C["text"],
                         activebackground=C["highlight"],activeforeground=C["text"],relief="flat",cursor="hand2",padx=12,pady=4)

    def _tick_clock(self):
        self.clock_lbl.config(text=datetime.now().strftime("%Y-%m-%d  %H:%M:%S")); self.after(1000,self._tick_clock)

    def _connect(self):
        port=self.port_var.get(); baud=int(self.baud_var.get()); proto=self.proto_var.get()
        if not port: messagebox.showerror("خطأ","الرجاء تحديد منفذ COM"); return
        if self.plc.connect(port,baud,proto): self.status_lbl.config(text=f"● متصل على {port} ({proto})",fg=C["success"]); messagebox.showinfo("اتصال",f"تم الاتصال بنجاح على {port} @ {baud} ({proto})")
        else: self.status_lbl.config(text="● فشل الاتصال",fg=C["danger"]); messagebox.showerror("خطأ",f"تعذّر فتح {port}")

    def _disconnect(self):
        self.auto_var.set(False); self.auto_read=False; self.plc.disconnect(); self.status_lbl.config(text="● غير متصل",fg=C["danger"])

    def _refresh_ports(self):
        ports=DeltaPLC.list_ports() or ["COM1","COM2","COM3"]; self.port_cb["values"]=ports
        if ports: self.port_cb.current(0)

    def _read_plc(self):
        if not self.plc.connected: messagebox.showwarning("تنبيه","غير متصل بالـ PLC"); return
        def _do_read():
            data=self.plc.read_all()
            tanks=self.plc.read_tank_balances()
            self.after(0,self._apply_plc_data,data,tanks)
        threading.Thread(target=_do_read,daemon=True).start()

    def _apply_plc_data(self,data,tanks=None):
        # Merge 32-bit fine_material into data so live_vars and form_vars get it
        if tanks and "fine_material" in tanks:
            data["fine_material"]=tanks["fine_material"]
        for k,v in self.live_vars.items(): v.set(str(data.get(k,0)))
        for k in ("production_qty","mix_count","cement_tank1","cement_tank2","gravel","fine_material"):
            if k in self.form_vars: self.form_vars[k].set(str(data.get(k,0)))
        self.form_vars["date"].set(date.today().strftime("%Y-%m-%d"))
        if tanks:
            self._apply_tank_data(tanks)
        # Cache most recent PLC snapshot so dashboard can show live values
        self._plc_last=dict(data or {})
        if tanks: self._plc_last.update(tanks)
        self._plc_last_ts=datetime.now()
        # Refresh dashboard immediately when PLC data arrives
        if hasattr(self,"_refresh_dashboard"):
            try: self._refresh_dashboard()
            except Exception as e: LOG.warning(f"dashboard refresh on PLC: {e}")

    def _apply_tank_data(self,tanks):
        """Update cement tab tank balance labels from PLC 32-bit registers"""
        t1=tanks.get("tank1_balance",0); t2=tanks.get("tank2_balance",0)
        total=t1+t2
        self.tank1_bal_var.set(f"{t1:,}"); self.tank2_bal_var.set(f"{t2:,}")
        # Total cement balance = Tank 1 + Tank 2
        self.cement_bal_var.set(f"{total:,}")
        info=get_cement_balance(); thresh=info["threshold"]
        self.cement_bal_lbl.config(fg=C["danger"] if total<thresh else C["success"])
        self.tank1_bal_lbl.config(fg=C["danger"] if t1<thresh else C["success"])
        self.tank2_bal_lbl.config(fg=C["danger"] if t2<thresh else C["success"])

    def _read_tank_balances(self):
        """Manual read of tank balances from PLC (button in cement tab)"""
        if not self.plc.connected: messagebox.showwarning("تنبيه","غير متصل بالـ PLC"); return
        def _do():
            tanks=self.plc.read_tank_balances()
            self.after(0,self._apply_tank_data,tanks)
        threading.Thread(target=_do,daemon=True).start()

    def _toggle_auto(self):
        self.auto_read=self.auto_var.get()
        if self.auto_read: self._auto_loop()

    def _auto_loop(self):
        if not self.auto_read: return
        def _do():
            data=self.plc.read_all()
            tanks=self.plc.read_tank_balances()
            self.after(0,self._apply_plc_data,data,tanks)
        if self.plc.connected: threading.Thread(target=_do,daemon=True).start()
        self.after(5000,self._auto_loop)

    def _save_record(self):
        try:
            data={"record_date":self.form_vars["date"].get().strip(),"brick_type":self.form_vars["brick_type"].get().strip(),
                  "production_qty":int(self.form_vars["production_qty"].get() or 0),"mix_count":int(self.form_vars["mix_count"].get() or 0),
                  "cement_tank1":int(self.form_vars["cement_tank1"].get() or 0),"cement_tank2":int(self.form_vars["cement_tank2"].get() or 0),
                  "gravel":int(self.form_vars["gravel"].get() or 0),"fine_material":int(self.form_vars["fine_material"].get() or 0),
                  "notes":self.notes_var.get().strip(),
                  "shift":getattr(self,"shift_var",tk.StringVar(value="")).get().strip(),
                  "operator":getattr(self,"operator_var",tk.StringVar(value="")).get().strip()}
        except ValueError: messagebox.showerror("خطأ","القيم يجب أن تكون أرقاماً صحيحة"); return
        if not data["record_date"] or not data["brick_type"]: messagebox.showerror("خطأ","التاريخ ونوع الطوب مطلوبان"); return
        try:
            save_record(data)
            toast(self,"✅ تم حفظ السجل بنجاح","success")
            LOG.info(f"Record saved: {data['record_date']} {data['brick_type']} qty={data['production_qty']}")
            self._load_records()
            if hasattr(self,"_refresh_dashboard"):
                try: self._refresh_dashboard()
                except Exception: pass
        except Exception as e:
            LOG.error(f"save_record: {e}"); messagebox.showerror("خطأ",f"تعذّر الحفظ: {e}")

    def _load_records(self): self._populate_tree(fetch_records())

    def _search_records(self):
        self._populate_tree(fetch_records({"date_from":self.f_date_from.get().strip() or None,
                                           "date_to":self.f_date_to.get().strip() or None,"brick_type":self.f_brick.get()}))

    def _populate_tree(self,rows):
        for i in self.tree.get_children(): self.tree.delete(i)
        for r in rows: self.tree.insert("","end",iid=str(r[0]),values=(r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7],r[8],r[9]))
        total=sum(r[3] for r in rows)
        self.summary_lbl.config(text=f"إجمالي السجلات: {len(rows)}   |   إجمالي الإنتاج: {total:,} قطعة")

    def _delete_selected(self):
        sel=self.tree.selection()
        if not sel: messagebox.showwarning("تنبيه","الرجاء تحديد سجل للحذف"); return
        if messagebox.askyesno("تأكيد","هل تريد حذف السجل المحدد نهائياً؟"): delete_record(int(sel[0])); self._load_records()

    # ══ Password & User Management ════════════════════════════════════════════
    def _change_password_dialog(self):
        win=tk.Toplevel(self); win.title("تغيير كلمة المرور"); win.configure(bg=C["surface"]); win.geometry("380x280")
        win.resizable(False,False); win.grab_set()
        tk.Label(win,text="🔑  تغيير كلمة المرور",font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(pady=(16,12))
        fr=tk.Frame(win,bg=C["surface"],padx=30); fr.pack(fill="x")
        tk.Label(fr,text="كلمة المرور الحالية:",font=self.f_label,bg=C["surface"],fg=C["muted"],anchor="e").pack(fill="x")
        old_var=tk.StringVar()
        tk.Entry(fr,textvariable=old_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",show="*",justify="center").pack(fill="x",ipady=4,pady=(0,8))
        tk.Label(fr,text="كلمة المرور الجديدة:",font=self.f_label,bg=C["surface"],fg=C["muted"],anchor="e").pack(fill="x")
        new_var=tk.StringVar()
        tk.Entry(fr,textvariable=new_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",show="*",justify="center").pack(fill="x",ipady=4,pady=(0,8))
        tk.Label(fr,text="تأكيد كلمة المرور:",font=self.f_label,bg=C["surface"],fg=C["muted"],anchor="e").pack(fill="x")
        conf_var=tk.StringVar()
        tk.Entry(fr,textvariable=conf_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",show="*",justify="center").pack(fill="x",ipady=4,pady=(0,12))
        def do_change():
            if new_var.get()!=conf_var.get(): messagebox.showerror("خطأ","كلمة المرور الجديدة غير متطابقة",parent=win); return
            if len(new_var.get())<3: messagebox.showerror("خطأ","كلمة المرور يجب أن تكون 3 أحرف على الأقل",parent=win); return
            if change_password(self.current_user,old_var.get(),new_var.get()):
                messagebox.showinfo("تم","تم تغيير كلمة المرور بنجاح",parent=win); win.destroy()
            else: messagebox.showerror("خطأ","كلمة المرور الحالية غير صحيحة",parent=win)
        tk.Button(fr,text="تغيير",command=do_change,font=self.f_btn,bg=C["accent"],fg=C["bg"],relief="flat",cursor="hand2",padx=16,pady=4).pack(fill="x")

    def _manage_users_dialog(self):
        win=tk.Toplevel(self); win.title("إدارة المستخدمين"); win.configure(bg=C["bg"]); win.geometry("520x420")
        win.resizable(False,False); win.grab_set()
        tk.Label(win,text="👥  إدارة المستخدمين",font=self.f_header,bg=C["bg"],fg=C["accent"]).pack(pady=(12,8))
        # Users list
        list_fr=tk.Frame(win,bg=C["bg"]); list_fr.pack(fill="both",expand=True,padx=18,pady=(0,8))
        cols=("المستخدم","الصلاحية","تاريخ الإنشاء")
        u_tree=ttk.Treeview(list_fr,columns=cols,show="headings",height=8)
        for c in cols: u_tree.heading(c,text=c); u_tree.column(c,width=150,anchor="center")
        u_tree.pack(fill="both",expand=True)
        def refresh_list():
            for i in u_tree.get_children(): u_tree.delete(i)
            for u,r,d in list_users(): u_tree.insert("","end",values=(u,"مدير" if r=="admin" else "مستخدم",d or ""))
        refresh_list()
        # Add user section
        add_fr=tk.Frame(win,bg=C["surface"],padx=14,pady=10); add_fr.pack(fill="x",padx=18,pady=(0,10))
        tk.Label(add_fr,text="إضافة مستخدم جديد:",font=self.f_small,bg=C["surface"],fg=C["accent"]).grid(row=0,column=0,columnspan=4,sticky="e",pady=(0,6))
        tk.Label(add_fr,text="الاسم:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=1,column=3,sticky="e",padx=4)
        nu_var=tk.StringVar()
        tk.Entry(add_fr,textvariable=nu_var,font=self.f_small,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",width=14).grid(row=1,column=2,padx=4,ipady=3)
        tk.Label(add_fr,text="كلمة المرور:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=1,column=1,sticky="e",padx=4)
        np_var=tk.StringVar()
        tk.Entry(add_fr,textvariable=np_var,font=self.f_small,bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",width=14,show="*").grid(row=1,column=0,padx=4,ipady=3)
        def do_add():
            n=nu_var.get().strip(); p=np_var.get()
            if not n or not p: messagebox.showerror("خطأ","الرجاء إدخال الاسم وكلمة المرور",parent=win); return
            if add_user(n,p): refresh_list(); nu_var.set(""); np_var.set(""); messagebox.showinfo("تم",f"تم إضافة المستخدم {n}",parent=win)
            else: messagebox.showerror("خطأ","اسم المستخدم موجود مسبقاً",parent=win)
        def do_del():
            sel=u_tree.selection()
            if not sel: messagebox.showwarning("تنبيه","الرجاء تحديد مستخدم",parent=win); return
            uname=u_tree.item(sel[0])["values"][0]
            if uname=="admin": messagebox.showerror("خطأ","لا يمكن حذف المدير الرئيسي",parent=win); return
            if messagebox.askyesno("تأكيد",f"حذف المستخدم {uname}؟",parent=win): delete_user(uname); refresh_list()
        bf=tk.Frame(add_fr,bg=C["surface"]); bf.grid(row=2,column=0,columnspan=4,pady=(8,0))
        tk.Button(bf,text="إضافة",command=do_add,font=self.f_small,bg=C["success"],fg=C["bg"],relief="flat",cursor="hand2",padx=10,pady=2).pack(side="right",padx=4)
        tk.Button(bf,text="حذف المحدد",command=do_del,font=self.f_small,bg=C["danger"],fg=C["bg"],relief="flat",cursor="hand2",padx=10,pady=2).pack(side="right",padx=4)

    # ══ Cement Inventory Tab ══════════════════════════════════════════════════
    def _build_cement_tab(self):
        root=self.tab_cement
        # Balance card at top
        bal_fr=tk.Frame(root,bg=C["surface"],pady=12); bal_fr.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(bal_fr,text="🏗  مخزون الأسمنت",font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(side="right",padx=14)
        info=get_cement_balance()
        self.cement_bal_var=tk.StringVar(value=f"{info['balance']:,.0f}")
        self.cement_unit_var=tk.StringVar(value=info["unit"])
        bal_card=tk.Frame(bal_fr,bg=C["panel"],padx=16,pady=8); bal_card.pack(side="right",padx=14)
        tk.Label(bal_card,text="الرصيد الحالي:",font=self.f_label,bg=C["panel"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.cement_bal_lbl=tk.Label(bal_card,textvariable=self.cement_bal_var,font=("Tahoma",18,"bold"),bg=C["panel"],fg=C["success"])
        self.cement_bal_lbl.pack(side="right",padx=4)
        tk.Label(bal_card,textvariable=self.cement_unit_var,font=self.f_label,bg=C["panel"],fg=C["muted"]).pack(side="right",padx=(0,4))
        # Alert threshold
        th_fr=tk.Frame(bal_fr,bg=C["surface"]); th_fr.pack(side="left",padx=14)
        tk.Label(th_fr,text="حد التنبيه:",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=2)
        self.cement_thresh_var=tk.StringVar(value=str(int(info["threshold"])))
        tk.Entry(th_fr,textvariable=self.cement_thresh_var,font=self.f_small,bg=C["panel"],fg=C["text"],
                 insertbackground=C["text"],relief="flat",width=8,justify="center").pack(side="right",padx=2,ipady=2)
        tk.Button(th_fr,text="حفظ",command=self._save_cement_settings,font=("Tahoma",9),bg=C["muted"],
                  fg=C["text"],relief="flat",cursor="hand2",padx=6,pady=1).pack(side="right",padx=4)
        # ── PLC Tank balance cards (32-bit from D430/D431 and D444/D445) ──
        tank_fr=tk.Frame(root,bg=C["surface"],pady=10); tank_fr.pack(fill="x",padx=18,pady=(6,0))
        # Tank 1 card
        t1_card=tk.Frame(tank_fr,bg=C["panel"],padx=18,pady=10); t1_card.pack(side="right",padx=12)
        tk.Label(t1_card,text="الخزان الأول (D430):",font=self.f_label,bg=C["panel"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.tank1_bal_var=tk.StringVar(value="---")
        self.tank1_bal_lbl=tk.Label(t1_card,textvariable=self.tank1_bal_var,font=("Tahoma",20,"bold"),bg=C["panel"],fg=C["accent"])
        self.tank1_bal_lbl.pack(side="right",padx=4)
        tk.Label(t1_card,textvariable=self.cement_unit_var,font=self.f_label,bg=C["panel"],fg=C["muted"]).pack(side="right",padx=(0,4))
        # Tank 2 card
        t2_card=tk.Frame(tank_fr,bg=C["panel"],padx=18,pady=10); t2_card.pack(side="right",padx=12)
        tk.Label(t2_card,text="الخزان الثاني (D444):",font=self.f_label,bg=C["panel"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.tank2_bal_var=tk.StringVar(value="---")
        self.tank2_bal_lbl=tk.Label(t2_card,textvariable=self.tank2_bal_var,font=("Tahoma",20,"bold"),bg=C["panel"],fg=C["accent"])
        self.tank2_bal_lbl.pack(side="right",padx=4)
        tk.Label(t2_card,textvariable=self.cement_unit_var,font=self.f_label,bg=C["panel"],fg=C["muted"]).pack(side="right",padx=(0,4))
        # Read tanks button
        self._btn(tank_fr,"🔄 قراءة الخزانات من PLC",self._read_tank_balances,C["accent"]).pack(side="left",padx=12)
        # Check alert
        self._check_cement_alert()
        # Input form
        tk.Frame(root,bg=C["border"],height=1).pack(fill="x",padx=18,pady=8)
        form=tk.Frame(root,bg=C["surface"],padx=14,pady=10); form.pack(fill="x",padx=18,pady=(0,4))
        tk.Label(form,text="تسجيل حركة أسمنت",font=self.f_header,bg=C["surface"],fg=C["accent"]).grid(row=0,column=0,columnspan=6,sticky="e",pady=(0,8))
        # Row 1
        tk.Label(form,text="التاريخ:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=1,column=5,sticky="e",padx=4)
        self.cem_date_var=tk.StringVar(value=date.today().strftime("%Y-%m-%d"))
        tk.Entry(form,textvariable=self.cem_date_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],
                 relief="flat",width=12,justify="center").grid(row=1,column=4,padx=4,ipady=4)
        tk.Label(form,text="نوع الحركة:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=1,column=3,sticky="e",padx=4)
        self.cem_op_var=tk.StringVar(value="incoming")
        op_cb=ttk.Combobox(form,textvariable=self.cem_op_var,values=["incoming","outgoing"],width=10,font=self.f_label,state="readonly")
        op_cb.grid(row=1,column=2,padx=4)
        tk.Label(form,text="الكمية:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=1,column=1,sticky="e",padx=4)
        self.cem_qty_var=tk.StringVar(value="0")
        tk.Entry(form,textvariable=self.cem_qty_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],
                 relief="flat",width=10,justify="center").grid(row=1,column=0,padx=4,ipady=4)
        # Row 2
        tk.Label(form,text="المورد:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=2,column=5,sticky="e",padx=4,pady=(8,0))
        self.cem_supplier_var=tk.StringVar()
        tk.Entry(form,textvariable=self.cem_supplier_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],
                 relief="flat",width=14,justify="center").grid(row=2,column=4,padx=4,ipady=4,pady=(8,0))
        tk.Label(form,text="رقم الشاحنة:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=2,column=3,sticky="e",padx=4,pady=(8,0))
        self.cem_truck_var=tk.StringVar()
        tk.Entry(form,textvariable=self.cem_truck_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],
                 relief="flat",width=12,justify="center").grid(row=2,column=2,padx=4,ipady=4,pady=(8,0))
        tk.Label(form,text="ملاحظات:",font=self.f_small,bg=C["surface"],fg=C["muted"]).grid(row=2,column=1,sticky="e",padx=4,pady=(8,0))
        self.cem_notes_var=tk.StringVar()
        tk.Entry(form,textvariable=self.cem_notes_var,font=self.f_label,bg=C["panel"],fg=C["text"],insertbackground=C["text"],
                 relief="flat",width=14,justify="center").grid(row=2,column=0,padx=4,ipady=4,pady=(8,0))
        for c in range(6): form.columnconfigure(c,weight=1)
        # Buttons
        btn_fr=tk.Frame(form,bg=C["surface"]); btn_fr.grid(row=3,column=0,columnspan=6,pady=(10,4))
        self._btn(btn_fr,"📥 وارد",lambda: self._add_cement("incoming"),C["success"]).pack(side="right",padx=6)
        self._btn(btn_fr,"📤 صادر",lambda: self._add_cement("outgoing"),C["accent2"]).pack(side="right",padx=6)
        # Filter bar
        tk.Frame(root,bg=C["border"],height=1).pack(fill="x",padx=18,pady=6)
        fbar=tk.Frame(root,bg=C["surface"],pady=6); fbar.pack(fill="x",padx=18)
        tk.Label(fbar,text="من:",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(0,4))
        self.cem_f_from=tk.StringVar()
        tk.Entry(fbar,textvariable=self.cem_f_from,font=self.f_small,bg=C["panel"],fg=C["text"],insertbackground=C["text"],
                 relief="flat",width=10,justify="center").pack(side="right",padx=4,ipady=2)
        tk.Label(fbar,text="إلى:",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(6,4))
        self.cem_f_to=tk.StringVar()
        tk.Entry(fbar,textvariable=self.cem_f_to,font=self.f_small,bg=C["panel"],fg=C["text"],insertbackground=C["text"],
                 relief="flat",width=10,justify="center").pack(side="right",padx=4,ipady=2)
        tk.Label(fbar,text="النوع:",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=(6,4))
        self.cem_f_op=tk.StringVar(value="الكل")
        ttk.Combobox(fbar,textvariable=self.cem_f_op,values=["الكل","incoming","outgoing"],width=8,font=self.f_small,state="readonly").pack(side="right",padx=4)
        self._btn(fbar,"🔍 بحث",self._search_cement,C["accent"]).pack(side="right",padx=6)
        self._btn(fbar,"📋 الكل",self._load_cement_records,C["muted"]).pack(side="right",padx=4)
        self._btn(fbar,"🗑 حذف",self._delete_cement_selected,C["danger"]).pack(side="left",padx=6)
        # Summary
        self.cem_summary_lbl=tk.Label(root,text="",font=self.f_small,bg=C["bg"],fg=C["muted"])
        self.cem_summary_lbl.pack(anchor="e",padx=22,pady=2)
        # Table
        cols=("#","التاريخ","النوع","الكمية","المورد","الشاحنة","الرصيد بعد","ملاحظات")
        col_w=(40,100,70,80,100,80,90,140)
        sty=ttk.Style()
        sty.configure("Cem.Treeview",background=C["panel"],foreground=C["text"],fieldbackground=C["panel"],rowheight=28,font=("Tahoma",10))
        sty.configure("Cem.Treeview.Heading",background=C["highlight"],foreground=C["accent"],font=("Tahoma",10,"bold"),relief="flat")
        sty.map("Cem.Treeview",background=[("selected",C["highlight"])],foreground=[("selected",C["accent"])])
        tf=tk.Frame(root,bg=C["bg"]); tf.pack(fill="both",expand=True,padx=18,pady=(4,14))
        self.cem_tree=ttk.Treeview(tf,columns=cols,show="headings",style="Cem.Treeview",selectmode="browse")
        for c,w in zip(cols,col_w): self.cem_tree.heading(c,text=c); self.cem_tree.column(c,width=w,anchor="center",minwidth=30)
        vsb=ttk.Scrollbar(tf,orient="vertical",command=self.cem_tree.yview); self.cem_tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="right",fill="y"); self.cem_tree.pack(fill="both",expand=True)

    def _add_cement(self,op):
        try:
            qty=float(self.cem_qty_var.get() or 0)
            if qty<=0: messagebox.showerror("خطأ","الكمية يجب أن تكون أكبر من صفر"); return
        except ValueError: messagebox.showerror("خطأ","الكمية يجب أن تكون رقماً"); return
        d=self.cem_date_var.get().strip()
        if not d: messagebox.showerror("خطأ","الرجاء إدخال التاريخ"); return
        self.cem_op_var.set(op)
        new_bal=add_cement_record(d,op,qty,self.cem_supplier_var.get().strip(),
                                  self.cem_truck_var.get().strip(),self.cem_notes_var.get().strip())
        self.cement_bal_var.set(f"{new_bal:,.0f}")
        self._check_cement_alert()
        self.cem_qty_var.set("0"); self.cem_supplier_var.set(""); self.cem_truck_var.set(""); self.cem_notes_var.set("")
        self._load_cement_records()
        op_text="وارد" if op=="incoming" else "صادر"
        messagebox.showinfo("تم",f"تم تسجيل {op_text} {qty:,.0f} — الرصيد الحالي: {new_bal:,.0f}")

    def _save_cement_settings(self):
        try: th=float(self.cement_thresh_var.get() or 5000)
        except ValueError: messagebox.showerror("خطأ","حد التنبيه يجب أن يكون رقماً"); return
        update_cement_settings(th,self.cement_unit_var.get())
        self._check_cement_alert()
        messagebox.showinfo("تم","تم حفظ إعدادات المخزون")

    def _check_cement_alert(self):
        info=get_cement_balance()
        if info["balance"]<=info["threshold"]:
            self.cement_bal_lbl.config(fg=C["danger"])
        else:
            self.cement_bal_lbl.config(fg=C["success"])

    def _load_cement_records(self):
        rows=fetch_cement_records()
        self._populate_cement_tree(rows)

    def _search_cement(self):
        f={}
        df=self.cem_f_from.get().strip(); dt=self.cem_f_to.get().strip(); op=self.cem_f_op.get()
        if df: f["date_from"]=df
        if dt: f["date_to"]=dt
        if op and op!="الكل": f["operation"]=op
        self._populate_cement_tree(fetch_cement_records(f or None))

    def _populate_cement_tree(self,rows):
        for i in self.cem_tree.get_children(): self.cem_tree.delete(i)
        total_in=0; total_out=0
        for r in rows:
            op_text="وارد" if r[2]=="incoming" else "صادر"
            self.cem_tree.insert("","end",iid=str(r[0]),values=(r[0],r[1],op_text,f"{r[3]:,.0f}",r[4],r[5],f"{r[7]:,.0f}",r[6]))
            if r[2]=="incoming": total_in+=r[3]
            else: total_out+=r[3]
        self.cem_summary_lbl.config(text=f"السجلات: {len(rows)}   |   إجمالي الوارد: {total_in:,.0f}   |   إجمالي الصادر: {total_out:,.0f}")
        # Refresh balance display
        info=get_cement_balance()
        self.cement_bal_var.set(f"{info['balance']:,.0f}")
        self._check_cement_alert()

    def _delete_cement_selected(self):
        sel=self.cem_tree.selection()
        if not sel: messagebox.showwarning("تنبيه","الرجاء تحديد سجل للحذف"); return
        if messagebox.askyesno("تأكيد","هل تريد حذف السجل المحدد؟ سيتم إعادة حساب الرصيد."):
            delete_cement_record(int(sel[0])); self._load_cement_records()

    # ══ Reset Registers Tab ═══════════════════════════════════════════════════════════
    def _build_reset_tab(self):
        root=self.tab_reset
        hdr=tk.Frame(root,bg=C["surface"],pady=10); hdr.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(hdr,text="🔄  مسح الرجسترات",font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(side="right",padx=14)
        
        main=tk.Frame(root,bg=C["bg"]); main.pack(fill="both",expand=True,padx=18,pady=14)
        
        # Manual
        manual=tk.Frame(main,bg=C["panel"],padx=14,pady=12); manual.pack(fill="x",pady=(0,10))
        tk.Label(manual,text="📌 المسح اليدوي",font=self.f_header,bg=C["panel"],fg=C["accent"]).pack(anchor="w",pady=(0,8))
        
        self.reset_d432=tk.BooleanVar(value=True)
        self.reset_d446=tk.BooleanVar(value=True)
        self.reset_d600=tk.BooleanVar(value=True)
        self.reset_d602=tk.BooleanVar(value=True)
        self.reset_d580=tk.BooleanVar(value=True)
        self.reset_d448=tk.BooleanVar(value=True)
        
        for text,var in [("☐ خزان الأسمنت 1 (D432)",self.reset_d432),
                         ("☐ خزان الأسمنت 2 (D446)",self.reset_d446),
                         ("☐ الناعمة (D600)",self.reset_d600),
                         ("☐ الصرار (D602)",self.reset_d602),
                         ("☐ عدد الخلطات (D580)",self.reset_d580),
                         ("☐ الإنتاج (D448)",self.reset_d448)]:
            tk.Checkbutton(manual,text=text,variable=var,bg=C["panel"],fg=C["text"],
                          selectcolor=C["bg"],activebackground=C["panel"],font=self.f_label).pack(anchor="w",pady=4)
        
        bf=tk.Frame(manual,bg=C["panel"]); bf.pack(fill="x",pady=(8,0))
        tk.Button(bf,text="🗑️ مسح المحدد",command=self._manual_reset,bg=C["danger"],fg=C["text"],font=self.f_label,relief="flat",padx=10,pady=4).pack(side="right",padx=4)
        tk.Button(bf,text="🗑️ مسح الكل",command=self._reset_all,bg=C["danger"],fg=C["text"],font=self.f_label,relief="flat",padx=10,pady=4).pack(side="right",padx=4)
        
        # Auto
        auto=tk.Frame(main,bg=C["panel"],padx=14,pady=12); auto.pack(fill="x",pady=(10,0))
        tk.Label(auto,text="⏰ المسح التلقائي",font=self.f_header,bg=C["panel"],fg=C["accent"]).pack(anchor="w",pady=(0,8))
        
        settings=load_register_reset_settings()
        self.reset_auto_var=tk.BooleanVar(value=settings["auto_enabled"])
        tk.Checkbutton(auto,text="🔲 تفعيل المسح التلقائي",variable=self.reset_auto_var,bg=C["panel"],
                      fg=C["text"],selectcolor=C["bg"],activebackground=C["panel"],font=self.f_label).pack(anchor="w",pady=8)
        
        time_fr=tk.Frame(auto,bg=C["panel"]); time_fr.pack(fill="x",pady=8)
        tk.Label(time_fr,text="الساعة:",font=self.f_label,bg=C["panel"],fg=C["text"]).pack(side="right",padx=(0,4))
        self.reset_hour=tk.StringVar(value=str(settings["reset_hour"]).zfill(2))
        tk.Spinbox(time_fr,from_=0,to=23,textvariable=self.reset_hour,width=3,font=self.f_label,bg=C["bg"],fg=C["text"],relief="flat").pack(side="right",padx=8)
        
        tk.Label(time_fr,text="الدقيقة:",font=self.f_label,bg=C["panel"],fg=C["text"]).pack(side="right",padx=(0,4))
        self.reset_minute=tk.StringVar(value=str(settings["reset_minute"]).zfill(2))
        tk.Spinbox(time_fr,from_=0,to=59,textvariable=self.reset_minute,width=3,font=self.f_label,bg=C["bg"],fg=C["text"],relief="flat").pack(side="right",padx=8)
        
        tk.Button(auto,text="💾 حفظ الإعدادات",command=self._save_reset_settings,bg=C["success"],fg=C["text"],font=self.f_label,relief="flat",padx=10,pady=4).pack(pady=(8,0))
    
    def _get_register_values(self):
        """جمع قيم الرجسترات الحالية قبل المسح"""
        values = {
            "cement_tank1": 0,
            "cement_tank2": 0,
            "fine_material": 0,
            "gravel": 0,
            "mix_count": 0,
            "production_qty": 0
        }
        
        if self.plc.connected:
            try:
                # قراءة رجسترات 16-bit
                values["cement_tank1"] = self.plc.read_register(0x11B0) or 0
                values["cement_tank2"] = self.plc.read_register(0x11BE) or 0
                values["mix_count"] = self.plc.read_register(0x1244) or 0
                values["gravel"] = self.plc.read_register(0x1258) or 0
                
                # قراءة رجسترات 32-bit
                val32_t1 = self.plc.read_register_32(0x11AE) or 0
                val32_t2 = self.plc.read_register_32(0x11BC) or 0
                val32_fine = self.plc.read_register_32(0x125A) or 0
                
                values["cement_tank1"] = val32_t1
                values["cement_tank2"] = val32_t2
                values["fine_material"] = val32_fine
            except Exception as e:
                print(f"خطأ في قراءة الرجسترات: {e}")
        
        return values


    def _write_register_16(self, address, value):
        """كتابة قيمة 16-bit إلى رجستر"""
        if not self.plc.connected:
            messagebox.showwarning("تحذير", "⚠️ PLC غير متصل")
            return False
        
        try:
            # Modbus ASCII write
            slave = 0x01
            func = 0x06  # Write Single Register
            lrc = self._calc_lrc(f"{slave:02X}{func:02X}{address:04X}{value:04X}")
            msg = f":{slave:02X}{func:02X}{address:04X}{value:04X}{lrc}\r\n"
            
            self.plc.ser.reset_input_buffer()
            self.plc.ser.write(msg.encode("ascii"))
            time.sleep(0.1)
            resp = self.plc.ser.read(64)
            
            return resp and len(resp) > 0
        except Exception as e:
            print(f"خطأ في الكتابة: {e}")
            return False


    def _calc_lrc(self, data):
        """حساب LRC للـ Modbus ASCII"""
        lrc = 0
        for i in range(0, len(data), 2):
            lrc += int(data[i:i+2], 16)
        lrc = (-lrc) & 0xFF
        return f"{lrc:02X}"
    def _refresh_live_display(self):
        """تحديث البطاقات المباشرة بقراءة جديدة من PLC"""
        if not self.plc.connected:
            return
        
        try:
            # قراءة الرجسترات من PLC
            production_qty = self.plc.read_register(0x11C0) or 0
            mix_count = self.plc.read_register(0x1244) or 0
            cement_tank1 = self.plc.read_register_32(0x11AE) or 0
            cement_tank2 = self.plc.read_register_32(0x11BC) or 0
            gravel = self.plc.read_register(0x1258) or 0
            fine_material = self.plc.read_register_32(0x125A) or 0
            
            # تحديث الـ StringVars
            self.live_vars["production_qty"].set(f"{production_qty:,}")
            self.live_vars["mix_count"].set(f"{mix_count:,}")
            self.live_vars["cement_tank1"].set(f"{cement_tank1:,}")
            self.live_vars["cement_tank2"].set(f"{cement_tank2:,}")
            self.live_vars["gravel"].set(f"{gravel:,}")
            self.live_vars["fine_material"].set(f"{fine_material:,}")
            
            # تحديث ألوان التنبيه للخزانات المنخفضة
            info = get_cement_balance()
            for key, val in [("cement_tank1", cement_tank1), ("cement_tank2", cement_tank2)]:
                if val <= info["threshold"]:
                    if key in self.live_labels:
                        self.live_labels[key].config(fg=C["danger"])
                else:
                    if key in self.live_labels:
                        self.live_labels[key].config(fg=C["success"])
        
        except Exception as e:
            print(f"خطأ في تحديث الواجهة: {e}")
    
    def _manual_reset(self):
        """✅ إصلاح: مسح الرجسترات المحددة بفعالية"""
        if not messagebox.askyesno("تأكيد", "هل تريد مسح الرجسترات المحددة؟"):
            return
        
        # 1️⃣ جمع القيم الأصلية قبل المسح
        original_values = self._get_register_values()
        
        # 2️⃣ إنشء كائن البيانات للتسجيل
        reset_data = {
            "cement_tank1": original_values["cement_tank1"] if self.reset_d432.get() else None,
            "cement_tank2": original_values["cement_tank2"] if self.reset_d446.get() else None,
            "fine_material": original_values["fine_material"] if self.reset_d600.get() else None,
            "gravel": original_values["gravel"] if self.reset_d602.get() else None,
            "mix_count": original_values["mix_count"] if self.reset_d580.get() else None,
            "production_qty": original_values["production_qty"] if self.reset_d448.get() else None,
        }
        
        # 3️⃣ كتابة الأصفار للرجسترات المختارة
        success = True
        messages = []
        
        if self.reset_d432.get():
            if self._write_register_16(0x11AE, 0):  # D432 (low word of D430)
                messages.append("✅ خزان الأسمنت 1 - تم المسح")
            else:
                messages.append("❌ خزان الأسمنت 1 - فشل المسح")
                success = False
        
        if self.reset_d446.get():
            if self._write_register_16(0x11BC, 0):  # D446 (low word of D444)
                messages.append("✅ خزان الأسمنت 2 - تم المسح")
            else:
                messages.append("❌ خزان الأسمنت 2 - فشل المسح")
                success = False
        
        if self.reset_d600.get():
            if self._write_register_16(0x125A, 0):  # D602 (fine_material)
                messages.append("✅ الناعمة - تم المسح")
            else:
                messages.append("❌ الناعمة - فشل المسح")
                success = False
        
        if self.reset_d602.get():
            if self._write_register_16(0x1258, 0):  # D600 (gravel)
                messages.append("✅ الصرار - تم المسح")
            else:
                messages.append("❌ الصرار - فشل المسح")
                success = False
        
        if self.reset_d580.get():
            if self._write_register_16(0x1244, 0):  # D580 (mix_count)
                messages.append("✅ عدد الخلطات - تم المسح")
            else:
                messages.append("❌ عدد الخلطات - فشل المسح")
                success = False
        
        if self.reset_d448.get():
            if self._write_register_16(0x11C0, 0):  # D448 (production_qty)
                messages.append("✅ الإنتاج - تم المسح")
            else:
                messages.append("❌ الإنتاج - فشل المسح")
                success = False
        
        # 4️⃣ تسجيل العملية في قاعدة البيانات
        if success:
            log_register_reset(
                reset_data["cement_tank1"] or 0,
                reset_data["cement_tank2"] or 0,
                reset_data["fine_material"] or 0,
                reset_data["gravel"] or 0,
                reset_data["mix_count"] or 0,
                reset_data["production_qty"] or 0,
                "manual"
            )
        
        # 5️⃣ تحديث الواجهة
        self._refresh_live_display()
        
        # 6️⃣ عرض الرسالة
        msg_text = "\n".join(messages)
        if success:
            messagebox.showinfo("تم ✅", f"تم مسح الرجسترات بنجاح:\n\n{msg_text}")
        else:
            messagebox.showwarning("تنبيه ⚠️", f"تم المسح مع بعض الأخطاء:\n\n{msg_text}")


    def _reset_all(self):
        """✅ إصلاح: مسح جميع الرجسترات بفعالية وأماناً"""
        if not messagebox.askyesno("تأكيد", "❗ هل تريد مسح جميع الرجسترات؟\n\nهذه العملية لا يمكن التراجع عنها!"):
            return
        
        # التحقق من الاتصال
        if not self.plc.connected:
            messagebox.showerror("خطأ", "❌ PLC غير متصل. يرجى الاتصال أولاً.")
            return
        
        # جمع القيم الأصلية
        original_values = self._get_register_values()
        
        # مسح جميع الرجسترات
        try:
            self._write_register_16(0x11AE, 0)  # D432 (Tank1)
            time.sleep(0.1)
            self._write_register_16(0x11BC, 0)  # D446 (Tank2)
            time.sleep(0.1)
            self._write_register_16(0x125A, 0)  # D602 (Fine material)
            time.sleep(0.1)
            self._write_register_16(0x1258, 0)  # D600 (Gravel)
            time.sleep(0.1)
            self._write_register_16(0x1244, 0)  # D580 (Mix count)
            time.sleep(0.1)
            self._write_register_16(0x11C0, 0)  # D448 (Production qty)
            time.sleep(0.1)
            
            # تسجيل في قاعدة البيانات
            log_register_reset(
                original_values["cement_tank1"],
                original_values["cement_tank2"],
                original_values["fine_material"],
                original_values["gravel"],
                original_values["mix_count"],
                original_values["production_qty"],
                "manual_all"
            )
            
            # تحديث الواجهة
            self._refresh_live_display()
            
            messagebox.showinfo("تم ✅", "✅ تم مسح جميع الرجسترات بنجاح!\n\nيمكنك الآن البدء برصد جديد.")
        
        except Exception as e:
            messagebox.showerror("خطأ", f"❌ فشل مسح الرجسترات:\n{str(e)}")

    def _save_reset_settings(self):
        try:
            hour=int(self.reset_hour.get()); minute=int(self.reset_minute.get())
            if not (0<=hour<=23 and 0<=minute<=59): raise ValueError
            save_register_reset_settings(self.reset_auto_var.get(),hour,minute)
            messagebox.showinfo("تم","✅ تم حفظ الإعدادات")
        except:
            messagebox.showerror("خطأ","❌ قيم غير صحيحة")

    # ══ Archive Production Tab ═══════════════════════════════════════════════════════════
    def _build_archive_tab(self):
        root=self.tab_archive
        hdr=tk.Frame(root,bg=C["surface"],pady=10); hdr.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(hdr,text="💾  تخزين الإنتاج",font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(side="right",padx=14)
        
        main=tk.Frame(root,bg=C["bg"]); main.pack(fill="both",expand=True,padx=18,pady=14)
        
        # Manual
        manual=tk.Frame(main,bg=C["panel"],padx=14,pady=12); manual.pack(fill="x",pady=(0,10))
        gf=tk.Frame(root,bg=C["bg"]); gf.pack(fill="x",padx=18,pady=4)
        
  
        
        
        tk.Label(manual,text="📌 التخزين اليدوي",font=self.f_header,bg=C["panel"],fg=C["accent"]).pack(anchor="w",pady=(0,8))
        
        form_fr=tk.Frame(manual,bg=C["panel"]); form_fr.pack(fill="x",pady=8)
      
        
        
        
        bf=tk.Frame(manual,bg=C["panel"]); bf.pack(fill="x",pady=(8,0))
        tk.Button(bf,text="💾 تخزين",command=self._save_record,bg=C["success"],fg=C["text"],font=self.f_label,relief="flat",padx=10,pady=4).pack(side="right",padx=4)
        
        # Auto
        auto=tk.Frame(main,bg=C["panel"],padx=14,pady=12); auto.pack(fill="x",pady=(10,0))
        tk.Label(auto,text="⏰ التخزين التلقائي",font=self.f_header,bg=C["panel"],fg=C["accent"]).pack(anchor="w",pady=(0,8))
        
        settings=load_auto_save_settings()
        self.arch_auto_var=tk.BooleanVar(value=settings["auto_enabled"])
        tk.Checkbutton(auto,text="🔲 تفعيل التخزين التلقائي",variable=self.arch_auto_var,bg=C["panel"],
                      fg=C["text"],selectcolor=C["bg"],activebackground=C["panel"],font=self.f_label).pack(anchor="w",pady=8)
        
        time_fr=tk.Frame(auto,bg=C["panel"]); time_fr.pack(fill="x",pady=8)
        tk.Label(time_fr,text="الساعة:",font=self.f_label,bg=C["panel"],fg=C["text"]).pack(side="right",padx=(0,4))
        self.arch_hour=tk.StringVar(value=str(settings["save_hour"]).zfill(2))
        tk.Spinbox(time_fr,from_=0,to=23,textvariable=self.arch_hour,width=3,font=self.f_label,bg=C["bg"],fg=C["text"],relief="flat").pack(side="right",padx=8)
        
        tk.Label(time_fr,text="الدقيقة:",font=self.f_label,bg=C["panel"],fg=C["text"]).pack(side="right",padx=(0,4))
        self.arch_minute=tk.StringVar(value=str(settings["save_minute"]).zfill(2))
        tk.Spinbox(time_fr,from_=0,to=59,textvariable=self.arch_minute,width=3,font=self.f_label,bg=C["bg"],fg=C["text"],relief="flat").pack(side="right",padx=8)
        
        tk.Button(auto,text="💾 حفظ الإعدادات",command=self._save_archive_settings,bg=C["success"],fg=C["text"],font=self.f_label,relief="flat",padx=10,pady=4).pack(pady=(8,0))

    

    def _save_archive_settings(self):
        try:
            hour=int(self.arch_hour.get()); minute=int(self.arch_minute.get())
            if not (0<=hour<=23 and 0<=minute<=59): raise ValueError
            save_auto_save_settings(self.arch_auto_var.get(),hour,minute)
            messagebox.showinfo("تم","✅ تم حفظ الإعدادات")
        except:
            messagebox.showerror("خطأ","❌ قيم غير صحيحة")

    # ══ Agent Tab ═══════════════════════════════════════════════════════════
    def _build_agent_tab(self):
        root=self.tab_agent
        # Header
        hdr=tk.Frame(root,bg=C["surface"],pady=10); hdr.pack(fill="x",padx=18,pady=(14,0))
        tk.Label(hdr,text="🤖  المساعد الذكي",font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(side="right",padx=14)
        tk.Label(hdr,text="اسأل عن أي تقرير أو معلومة",font=self.f_small,bg=C["surface"],fg=C["muted"]).pack(side="right",padx=4)
        self.bot_status_lbl=tk.Label(hdr,text="",font=self.f_small,bg=C["surface"],fg=C["whatsapp"])
        self.bot_status_lbl.pack(side="left",padx=14)
        self._btn(hdr,"⚙ إعدادات البوت",self._bot_settings_dialog,C["muted"]).pack(side="left",padx=4)
        self._update_bot_status()
        # Chat area
        tk.Frame(root,bg=C["border"],height=1).pack(fill="x",padx=18,pady=8)
        chat_fr=tk.Frame(root,bg=C["bg"]); chat_fr.pack(fill="both",expand=True,padx=18,pady=(0,4))
        self.chat_text=tk.Text(chat_fr,font=("Tahoma",11),bg=C["panel"],fg=C["text"],
                               relief="flat",wrap="word",state="disabled",padx=12,pady=8)
        chat_sb=ttk.Scrollbar(chat_fr,orient="vertical",command=self.chat_text.yview)
        self.chat_text.configure(yscrollcommand=chat_sb.set)
        chat_sb.pack(side="right",fill="y"); self.chat_text.pack(fill="both",expand=True)
        self.chat_text.tag_configure("user_tag",foreground=C["accent"],font=("Tahoma",11,"bold"),justify="right")
        self.chat_text.tag_configure("agent_tag",foreground="#58A6FF",font=("Tahoma",11,"bold"),justify="right")
        self.chat_text.tag_configure("msg_text",foreground=C["text"],font=("Tahoma",11),justify="right")
        self.chat_text.tag_configure("sep",foreground=C["border"],font=("Tahoma",8),justify="center")
        # Input area
        input_fr=tk.Frame(root,bg=C["surface"],padx=14,pady=10); input_fr.pack(fill="x",padx=18,pady=(0,14))
        self.agent_input_var=tk.StringVar()
        agent_entry=tk.Entry(input_fr,textvariable=self.agent_input_var,font=self.f_label,
                             bg=C["panel"],fg=C["text"],insertbackground=C["text"],relief="flat",justify="right")
        agent_entry.pack(side="right",fill="x",expand=True,ipady=8,padx=(8,0))
        agent_entry.bind("<Return>",lambda e: self._agent_send())
        self._btn(input_fr,"📤 إرسال",self._agent_send,C["accent"]).pack(side="right",padx=(8,0))
        self._btn(input_fr,"📲 إرسال عبر واتساب",self._agent_send_wa,C["whatsapp"]).pack(side="left",padx=(0,8))
        # Welcome message
        self._agent_add_message("agent",self.agent.process("مساعدة"))

    def _agent_send(self):
        msg=self.agent_input_var.get().strip()
        if not msg: return
        self.agent_input_var.set("")
        self._agent_add_message("user",msg)
        def process():
            response=self.agent.process(msg)
            self.after(0,self._agent_add_message,"agent",response)
        threading.Thread(target=process,daemon=True).start()

    def _agent_add_message(self,sender,text):
        self.chat_text.config(state="normal")
        ts=datetime.now().strftime("%H:%M")
        if sender=="user":
            self.chat_text.insert("end",f"\n👤 أنت — {ts}\n","user_tag")
        else:
            self.chat_text.insert("end",f"\n🤖 المساعد — {ts}\n","agent_tag")
        self.chat_text.insert("end",f"{text}\n","msg_text")
        self.chat_text.insert("end","─"*50+"\n","sep")
        self.chat_text.see("end"); self.chat_text.config(state="disabled")
        if sender=="agent": self._last_agent_response=text

    def _agent_send_wa(self):
        if not self._last_agent_response:
            messagebox.showwarning("تنبيه","لا يوجد رد لإرساله"); return
        bot=load_bot_settings()
        if bot["bot_enabled"] and bot["phone_number_id"] and bot["access_token"]:
            phones_raw=self.wa_phones_var.get().strip()
            if not phones_raw: messagebox.showerror("خطأ","الرجاء إدخال رقم هاتف في تبويب واتساب"); return
            phones=[p.strip() for p in phones_raw.split(",") if p.strip()]
            for phone in phones:
                clean=phone.replace("+","").replace(" ","")
                result=wa_cloud_send(bot["phone_number_id"],bot["access_token"],clean,self._last_agent_response)
                if "error" in result: self._agent_add_message("agent",f"❌ فشل الإرسال إلى {phone}: {result['error']}")
                else: self._agent_add_message("agent",f"✅ تم الإرسال إلى {phone} عبر Cloud API")
        elif PYWHATKIT_OK:
            phones_raw=self.wa_phones_var.get().strip()
            if not phones_raw: messagebox.showerror("خطأ","الرجاء إدخال رقم هاتف في تبويب واتساب"); return
            phones=[p.strip() for p in phones_raw.split(",") if p.strip()]
            threading.Thread(target=self._do_send_whatsapp,args=(phones,self._last_agent_response),daemon=True).start()
            self._agent_add_message("agent","📲 جاري الإرسال عبر واتساب...")
        else:
            messagebox.showerror("خطأ","لم يتم إعداد واتساب.\nإما أعد إعدادات Cloud API في البوت أو ثبّت pywhatkit")

    def _bot_settings_dialog(self):
        win=tk.Toplevel(self); win.title("إعدادات بوت واتساب"); win.configure(bg=C["surface"])
        win.geometry("520x480"); win.resizable(False,False)
        tk.Label(win,text="🤖 إعدادات بوت واتساب (Cloud API)",font=self.f_header,bg=C["surface"],fg=C["accent"]).pack(pady=(14,10))
        card=tk.Frame(win,bg=C["panel"],padx=20,pady=14); card.pack(padx=20,fill="x")
        bot=load_bot_settings()
        tk.Label(card,text="Phone Number ID:",font=self.f_label,bg=C["panel"],fg=C["muted"],anchor="e").grid(row=0,column=1,sticky="e",pady=4)
        phone_id_var=tk.StringVar(value=bot["phone_number_id"])
        tk.Entry(card,textvariable=phone_id_var,font=self.f_label,bg=C["bg"],fg=C["text"],insertbackground=C["text"],relief="flat",width=35).grid(row=0,column=0,pady=4,ipady=4,padx=4)
        tk.Label(card,text="Access Token:",font=self.f_label,bg=C["panel"],fg=C["muted"],anchor="e").grid(row=1,column=1,sticky="e",pady=4)
        token_var=tk.StringVar(value=bot["access_token"])
        tk.Entry(card,textvariable=token_var,font=self.f_label,bg=C["bg"],fg=C["text"],insertbackground=C["text"],relief="flat",width=35,show="●").grid(row=1,column=0,pady=4,ipady=4,padx=4)
        tk.Label(card,text="Verify Token:",font=self.f_label,bg=C["panel"],fg=C["muted"],anchor="e").grid(row=2,column=1,sticky="e",pady=4)
        verify_var=tk.StringVar(value=bot["verify_token"])
        tk.Entry(card,textvariable=verify_var,font=self.f_label,bg=C["bg"],fg=C["text"],insertbackground=C["text"],relief="flat",width=35).grid(row=2,column=0,pady=4,ipady=4,padx=4)
        tk.Label(card,text="Webhook Port:",font=self.f_label,bg=C["panel"],fg=C["muted"],anchor="e").grid(row=3,column=1,sticky="e",pady=4)
        port_var=tk.StringVar(value=str(bot["webhook_port"]))
        tk.Entry(card,textvariable=port_var,font=self.f_label,bg=C["bg"],fg=C["text"],insertbackground=C["text"],relief="flat",width=10).grid(row=3,column=0,pady=4,ipady=4,padx=4,sticky="w")
        enabled_var=tk.BooleanVar(value=bot["bot_enabled"])
        tk.Checkbutton(card,text="تفعيل بوت واتساب",variable=enabled_var,bg=C["panel"],fg=C["text"],
                       selectcolor=C["bg"],activebackground=C["panel"],font=self.f_label).grid(row=4,column=0,columnspan=2,pady=8)
        def save_and_apply():
            save_bot_settings(phone_id_var.get().strip(),token_var.get().strip(),verify_var.get().strip(),int(port_var.get()),enabled_var.get())
            if enabled_var.get(): self._start_webhook_server()
            else: self._stop_webhook_server()
            self._update_bot_status()
            messagebox.showinfo("تم","✅ تم حفظ إعدادات البوت",parent=win)
        bf=tk.Frame(win,bg=C["surface"]); bf.pack(pady=14)
        self._btn(bf,"💾 حفظ",save_and_apply,C["success"]).pack(side="right",padx=8)
        self._btn(bf,"إغلاق",win.destroy,C["muted"]).pack(side="right",padx=8)
        # Instructions
        info_fr=tk.Frame(win,bg=C["surface"],padx=20); info_fr.pack(fill="x",padx=20,pady=(4,14))
        steps=("📋 لإعداد البوت:\n"
               "1. أنشئ تطبيق في developers.facebook.com\n"
               "2. فعّل WhatsApp Business API\n"
               "3. انسخ Phone Number ID و Access Token\n"
               "4. اضبط webhook URL على عنوان IP:Port\n"
               "5. فعّل البوت من هنا")
        tk.Label(info_fr,text=steps,font=self.f_small,bg=C["surface"],fg=C["muted"],anchor="e",justify="right",wraplength=460).pack(fill="x")

    def _start_webhook_server(self):
        if self._webhook_server: return
        bot=load_bot_settings()
        if not bot["bot_enabled"]: return
        try:
            port=bot["webhook_port"]
            WhatsAppWebhookHandler.bot_settings=bot; WhatsAppWebhookHandler.agent=self.agent
            WhatsAppWebhookHandler.log_callback=lambda msg: self.after(0,self._agent_add_message,"agent",f"🌐 {msg}")
            self._webhook_server=HTTPServer(("0.0.0.0",port),WhatsAppWebhookHandler)
            threading.Thread(target=self._webhook_server.serve_forever,daemon=True).start()
            self._agent_add_message("agent",f"🌐 خادم webhook يعمل على المنفذ {port}")
        except Exception as e:
            self._agent_add_message("agent",f"❌ فشل بدء خادم webhook: {e}")

    def _stop_webhook_server(self):
        if self._webhook_server:
            self._webhook_server.shutdown(); self._webhook_server=None

    def _update_bot_status(self):
        bot=load_bot_settings()
        if bot["bot_enabled"]: self.bot_status_lbl.config(text=f"🤖 البوت نشط — المنفذ {bot['webhook_port']}",fg=C["success"])
        else: self.bot_status_lbl.config(text="🤖 البوت غير مفعّل",fg=C["muted"])
        
        # ── Auto Archive Scheduler ───────────────────────────────────────────────
    def _start_archive_scheduler(self):
        
        
        def loop():
            while self.archive_scheduler_running:
                
                time.sleep(10)  # فحص كل 30 ثانية
                
                try:
                    settings = load_auto_save_settings()
                    now = datetime.now()
                    today = now.strftime("%Y-%m-%d")
                    
                    # هل حان وقت التخزين التلقائي ولم يتم اليوم؟
                    if (settings["auto_enabled"] and now.hour == settings["save_hour"] and now.minute == settings["save_minute"] and settings["last_save"] != today):
                            
                            self._save_record()
                            
                            self._log_archive("⏰ جاري التخزين التلقائي للإنتاج...")

                

                      

                except Exception as e:
                    self._log_archive(f"❌ خطأ في التخزين التلقائي: {e}")

        threading.Thread(target=loop, daemon=True).start()

    def _mark_archive_saved(self, today):
        """تحديث آخر تاريخ تخزين"""
        conn = sqlite3.connect(DB_PATH)
        c = conn.cursor()
        c.execute("UPDATE auto_save_settings SET last_save=? WHERE id=1", (today,))
        conn.commit()
        conn.close()

    def _log_archive(self, text):
        """سجل داخل تبويب التخزين (سيظهر في الـ Text widget الذي سنضيفه)"""
        line = f"[{datetime.now().strftime('%H:%M:%S')}] {text}\n"
        # إذا كان الـ log widget موجود (سنضيفه في التبويب)
        if hasattr(self, 'archive_log'):
            def _insert():
                self.archive_log.config(state="normal")
                self.archive_log.insert("end", line)
                self.archive_log.see("end")
                self.archive_log.config(state="disabled")
            self.after(0, _insert)
        else:
            print("ARCHIVE LOG:", line)  # fallback
    
    
    def on_close(self):
        self.wa_scheduler_running = False
        self.archive_scheduler_running = False
        self.backup_scheduler_running = False
        self.alerts_scheduler_running = False
        self.auto_read = False
        try: self._stop_webhook_server()
        except Exception: pass
        try: self.plc.disconnect()
        except Exception: pass
        LOG.info("Application shutting down")
        self.destroy()

def _apply_sv_theme():
    """Apply sv_ttk theme if available, based on saved preference."""
    if not SVTTK_OK: return
    try:
        mode=get_setting("theme","dark")
        sv_ttk.set_theme(mode if mode in ("dark","light") else "dark")
    except Exception as e:
        LOG.warning(f"sv_ttk apply failed: {e}")

if __name__=="__main__":
    LOG.info("Application starting")
    try:
        init_db()
    except Exception as e:
        LOG.critical(f"DB init failed: {e}\n{traceback.format_exc()}")
        try: messagebox.showerror("خطأ فادح",f"فشل تهيئة قاعدة البيانات:\n{e}")
        except Exception: pass
        raise

    # ── Splash + Login ──
    boot=tk.Tk(); boot.withdraw()
    _apply_sv_theme()
    splash=Splash(boot); splash.set_status("جارٍ تجهيز قاعدة البيانات...")
    try:
        # Fire initial background tasks during splash
        splash.set_status("فحص النسخ الاحتياطية...")
        boot.update()
        # Non-blocking — run briefly then close splash
        boot.after(600,splash.finish)
        boot.update()
        time.sleep(0.4)
        splash.finish()
    except Exception: pass
    try: boot.destroy()
    except Exception: pass

    login=LoginWindow()
    _apply_sv_theme()
    login.mainloop()

    if login.result_user:
        app=PLCApp(username=login.result_user,role=login.result_role)
        _apply_sv_theme()
        app.protocol("WM_DELETE_WINDOW",app.on_close)
        # Welcome toast
        try: toast(app,f"مرحباً {login.result_user} 👋","info",3000)
        except Exception: pass
        app.mainloop()
