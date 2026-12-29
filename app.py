import os, sqlite3, hashlib, hmac, base64, json, time, secrets, io
from pathlib import Path
from datetime import datetime, date, timezone
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, UploadFile, File, Header, Request
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from dotenv import load_dotenv

load_dotenv(Path(__file__).parent / '.env')

ROOT = Path(__file__).parent
os.environ.setdefault("DATABASE_PATH", "data/khezaneh.db")
DB_PATH = ROOT / os.getenv("DATABASE_PATH", "data/khezaneh.db")
UPLOAD_DIR = ROOT / os.getenv("UPLOAD_DIR", "data/check_images")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH.parent.mkdir(parents=True, exist_ok=True)
# کلید امضای نشست: در اولین اجرا به‌صورت تصادفی در پوشه data ساخته می‌شود.
# در سرور عملیاتی بهتر است APP_SECRET در فایل .env تنظیم شود.
_secret_env = os.getenv("APP_SECRET", "").strip()
_secret_file = ROOT / "data" / "app_secret.key"
if _secret_env:
    SECRET = _secret_env
else:
    _secret_file.parent.mkdir(parents=True, exist_ok=True)
    if _secret_file.exists():
        SECRET = _secret_file.read_text(encoding="utf-8").strip()
    else:
        SECRET = secrets.token_urlsafe(48)
        try:
            with _secret_file.open("x", encoding="utf-8") as _sf:
                _sf.write(SECRET)
        except FileExistsError:
            SECRET = _secret_file.read_text(encoding="utf-8").strip()
if len(SECRET) < 32 or SECRET == "DEV_ONLY_CHANGE_THIS_SECRET":
    raise RuntimeError("APP_SECRET باید حداقل ۳۲ نویسه تصادفی باشد.")

app = FastAPI(title="خزانه چک معدن", version="1.11.0")
app.mount("/static", StaticFiles(directory=str(ROOT / "static")), name="static")

@app.middleware("http")
async def disable_browser_cache(request: Request, call_next):
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

def db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con

def normalize_digits(value: str) -> str:
    """Convert Persian and Arabic-Indic digits to ASCII digits."""
    table = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
    return value.translate(table)

def gregorian_to_jalali(value: str) -> str:
    """Convert an ISO Gregorian date (YYYY-MM-DD) to a zero-padded Jalali date."""
    try:
        d = date.fromisoformat(value)
    except (TypeError, ValueError):
        return value
    gy, gm, gd = d.year, d.month, d.day
    month_days = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    if gy > 1600:
        jy = 979
        gy -= 1600
    else:
        jy = 0
        gy -= 621
    gy2 = gy + 1 if gm > 2 else gy
    days = (365 * gy + (gy2 + 3) // 4 - (gy2 + 99) // 100
            + (gy2 + 399) // 400 - 80 + gd + month_days[gm - 1])
    jy += 33 * (days // 12053)
    days %= 12053
    jy += 4 * (days // 1461)
    days %= 1461
    if days > 365:
        jy += (days - 1) // 365
        days = (days - 1) % 365
    if days < 186:
        jm = 1 + days // 31
        jd = 1 + days % 31
    else:
        jm = 7 + (days - 186) // 30
        jd = 1 + (days - 186) % 30
    return f"{jy:04d}/{jm:02d}/{jd:02d}"


def validate_sayad_id(value: str) -> str:
    value = normalize_digits((value or "").strip())
    if not value.isdigit() or len(value) != 16:
        raise HTTPException(400, "شناسه صیادی باید دقیقاً ۱۶ رقم باشد")
    return value

def hash_password(password: str, salt: Optional[bytes] = None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 180000)
    return base64.b64encode(salt + digest).decode()

def verify_password(password, encoded):
    raw = base64.b64decode(encoded.encode())
    salt, expected = raw[:16], raw[16:]
    actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 180000)
    return hmac.compare_digest(actual, expected)

def init_db():
    con = db()
    con.execute("""CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
        display_name TEXT NOT NULL, role TEXT NOT NULL, password_hash TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1)""")
    con.execute("""CREATE TABLE IF NOT EXISTS user_permissions(
        user_id INTEGER NOT NULL, permission_key TEXT NOT NULL, allowed INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY(user_id, permission_key), FOREIGN KEY(user_id) REFERENCES users(id))""")
    con.execute("""CREATE TABLE IF NOT EXISTS audit_logs(
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
        display_name TEXT NOT NULL, action TEXT NOT NULL, entity_type TEXT NOT NULL,
        entity_id INTEGER, details TEXT DEFAULT '', created_at TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS customers(
        id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT UNIQUE NOT NULL,
        phone TEXT DEFAULT '', notes TEXT DEFAULT '', risk_override TEXT NOT NULL DEFAULT 'auto',
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS checks(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        direction TEXT NOT NULL CHECK(direction IN ('incoming','outgoing')),
        sayad_id TEXT NOT NULL, amount INTEGER NOT NULL, due_date TEXT NOT NULL,
        bank TEXT DEFAULT '', party_name TEXT NOT NULL, recipient_user TEXT NOT NULL,
        description TEXT DEFAULT '', status TEXT NOT NULL DEFAULT 'registered',
        image_path TEXT DEFAULT '', created_by TEXT NOT NULL,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
        check_type TEXT NOT NULL DEFAULT 'normal',
        replaces_check_id INTEGER, replaced_by_id INTEGER,
        UNIQUE(sayad_id))""")
    # مهاجرت افزایشی؛ اطلاعات موجود حفظ می‌شوند.
    cols = {r[1] for r in con.execute("PRAGMA table_info(checks)").fetchall()}
    for col in ("issuer_name", "issuer_phone", "customer_phone", "received_date"):
        if col not in cols:
            con.execute(f"ALTER TABLE checks ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
    cols = {r[1] for r in con.execute("PRAGMA table_info(checks)").fetchall()}
    if "check_serial" not in cols:
        con.execute("ALTER TABLE checks ADD COLUMN check_serial TEXT NOT NULL DEFAULT ''")
    if "check_type" not in cols:
        con.execute("ALTER TABLE checks ADD COLUMN check_type TEXT NOT NULL DEFAULT 'normal'")
    if "replaces_check_id" not in cols:
        con.execute("ALTER TABLE checks ADD COLUMN replaces_check_id INTEGER")
    if "replaced_by_id" not in cols:
        con.execute("ALTER TABLE checks ADD COLUMN replaced_by_id INTEGER")
    con.execute("CREATE INDEX IF NOT EXISTS idx_checks_type_due ON checks(check_type,due_date)")
    con.execute("CREATE INDEX IF NOT EXISTS idx_checks_replacement ON checks(replaces_check_id,replaced_by_id)")
    con.execute("""CREATE TABLE IF NOT EXISTS account_entries(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        customer_id INTEGER NOT NULL,
        entry_type TEXT NOT NULL CHECK(entry_type IN ('charge','payment')),
        amount INTEGER NOT NULL CHECK(amount > 0),
        payment_method TEXT DEFAULT '',
        check_id INTEGER UNIQUE,
        description TEXT DEFAULT '',
        entry_date TEXT NOT NULL,
        created_by TEXT NOT NULL,
        created_at TEXT NOT NULL
    )""")
    con.execute("CREATE INDEX IF NOT EXISTS idx_account_entries_customer_date ON account_entries(customer_id,entry_date,id)")
    entry_cols = {r[1] for r in con.execute("PRAGMA table_info(account_entries)").fetchall()}
    if "reversal_for_check_id" not in entry_cols:
        con.execute("ALTER TABLE account_entries ADD COLUMN reversal_for_check_id INTEGER")
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_account_reversal_check ON account_entries(reversal_for_check_id) WHERE reversal_for_check_id IS NOT NULL")
    # پیوند هر سند تسویه به چک و هر سند برگشت به سند پرداخت اصلی؛ مهاجرت افزایشی و بدون حذف سوابق.
    entry_cols = {r[1] for r in con.execute("PRAGMA table_info(account_entries)").fetchall()}
    if "settlement_for_check_id" not in entry_cols:
        con.execute("ALTER TABLE account_entries ADD COLUMN settlement_for_check_id INTEGER")
    if "reversal_for_entry_id" not in entry_cols:
        con.execute("ALTER TABLE account_entries ADD COLUMN reversal_for_entry_id INTEGER")
    con.execute("UPDATE account_entries SET settlement_for_check_id=check_id WHERE check_id IS NOT NULL AND entry_type='payment' AND settlement_for_check_id IS NULL")
    # اسناد اصلاحی قدیمی که check_id نداشتند از شرح سند به چک اصلی متصل می‌شوند.
    con.execute("""UPDATE account_entries
        SET settlement_for_check_id=(
            SELECT k.id FROM checks k
            WHERE instr(account_entries.description,k.sayad_id)>0 LIMIT 1
        )
        WHERE settlement_for_check_id IS NULL AND check_id IS NULL AND entry_type='payment'
          AND (description LIKE 'سند اصلاحی وصول چک %' OR description LIKE 'وصول چک دریافتی %')
          AND EXISTS (SELECT 1 FROM checks k WHERE instr(account_entries.description,k.sayad_id)>0)""")
    con.execute("""UPDATE account_entries
        SET reversal_for_entry_id=(
            SELECT e.id FROM account_entries e
            WHERE e.settlement_for_check_id=account_entries.reversal_for_check_id
              AND e.entry_type='payment' AND e.id<account_entries.id
            ORDER BY e.id DESC LIMIT 1
        )
        WHERE reversal_for_check_id IS NOT NULL AND reversal_for_entry_id IS NULL
          AND EXISTS (SELECT 1 FROM account_entries e
                      WHERE e.settlement_for_check_id=account_entries.reversal_for_check_id
                        AND e.entry_type='payment' AND e.id<account_entries.id)""")
    con.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_account_reversal_entry ON account_entries(reversal_for_entry_id) WHERE reversal_for_entry_id IS NOT NULL")
    con.execute("CREATE INDEX IF NOT EXISTS idx_account_settlement_check ON account_entries(settlement_for_check_id,entry_type,id)")
    # حساب‌های اولیه فقط هنگام نصب تازه ساخته می‌شوند؛ هیچ حساب/رمز موجودی بازنویسی نمی‌شود.
    seed = [
        ("manager", "مدیر معدن", "manager", os.getenv("INITIAL_MANAGER_PASSWORD", "").strip()),
        ("accounting", "حسابداری", "accounting", os.getenv("INITIAL_ACCOUNTING_PASSWORD", "").strip()),
        ("scale", "اپراتور باسکول", "operator", os.getenv("INITIAL_SCALE_PASSWORD", "").strip())
    ]
    generated_credentials = []
    for username, name, role, configured_password in seed:
        exists = con.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
        if not exists:
            password = configured_password or secrets.token_urlsafe(18)
            if len(password) < 12:
                raise RuntimeError(f"گذرواژه اولیه {username} باید حداقل ۱۲ نویسه باشد.")
            con.execute("INSERT INTO users(username,display_name,role,password_hash) VALUES(?,?,?,?)",
                        (username, name, role, hash_password(password)))
            if not configured_password:
                generated_credentials.append(f"{username}: {password}")
    if generated_credentials:
        credential_file = ROOT / "data" / "initial_credentials.txt"
        if not credential_file.exists():
            credential_file.write_text(
                "گذرواژه‌های اولیه تولیدشده؛ پس از ورود و تغییر رمز، این فایل را حذف کنید.\n" +
                "\n".join(generated_credentials) + "\n",
                encoding="utf-8"
            )
            try:
                os.chmod(credential_file, 0o600)
            except OSError:
                pass
    con.execute("""INSERT OR IGNORE INTO customers(name,created_at,updated_at)
        SELECT DISTINCT party_name, COALESCE(created_at,?), COALESCE(updated_at,?) FROM checks WHERE TRIM(party_name)<>''""",
        (datetime.utcnow().isoformat(timespec="seconds"),datetime.utcnow().isoformat(timespec="seconds")))
    con.commit()
    con.close()

init_db()

def log_event(con, user, action, entity_type, entity_id=None, details=""):
    """ثبت رویدادهای مهم برای قابلیت پیگیری تغییرات."""
    con.execute("""INSERT INTO audit_logs(username,display_name,action,entity_type,entity_id,details,created_at)
        VALUES(?,?,?,?,?,?,?)""", (user["username"], user["display_name"], action,
        entity_type, entity_id, json.dumps(details, ensure_ascii=False) if not isinstance(details, str) else details,
        datetime.utcnow().isoformat(timespec="seconds")))


def active_check_settlement(con, check_id):
    """آخرین پرداخت فعال مرتبط با چک را برمی‌گرداند؛ پرداخت برگشت‌خورده فعال محسوب نمی‌شود."""
    return con.execute("""SELECT e.* FROM account_entries e
        LEFT JOIN account_entries r ON r.reversal_for_entry_id=e.id
        WHERE e.settlement_for_check_id=? AND e.entry_type='payment' AND r.id IS NULL
        ORDER BY e.id DESC LIMIT 1""", (check_id,)).fetchone()


def add_check_settlement(con, check_id, customer_id, amount, description, user, now):
    """در هر لحظه فقط یک تسویه فعال برای چک ثبت می‌کند؛ سوابق قبلی حفظ می‌شوند."""
    active = active_check_settlement(con, check_id)
    if active:
        return None
    legacy = con.execute("SELECT id FROM account_entries WHERE check_id=?", (check_id,)).fetchone()
    linked_check_id = None if legacy else check_id
    cur = con.execute("""INSERT INTO account_entries
        (customer_id,entry_type,amount,payment_method,check_id,description,entry_date,created_by,created_at,settlement_for_check_id)
        VALUES(?,'payment',?,'check',?,?,?,?,?,?)""",
        (customer_id, amount, linked_check_id, description, date.today().isoformat(), user["username"], now, check_id))
    return cur


def reverse_active_check_settlement(con, check_id, check_sayad_id, user, now, reason=""):
    """تسویه فعال را با سند بدهکار مستقل و قابل تکرار خنثی می‌کند."""
    payment = active_check_settlement(con, check_id)
    if not payment:
        return None
    # ستون قدیمی فقط برای سازگاری با سوابق قبلی نگه داشته می‌شود؛ یکتایی جدید بر مبنای سند پرداخت است.
    legacy_reversal = con.execute("SELECT id FROM account_entries WHERE reversal_for_check_id=?", (check_id,)).fetchone()
    legacy_check_link = None if legacy_reversal else check_id
    detail = f"برگشت تسویه چک {check_sayad_id}؛ بدهی مجدداً برقرار شد"
    if reason:
        detail += f"؛ دلیل: {reason}"
    cur = con.execute("""INSERT INTO account_entries
        (customer_id,entry_type,amount,payment_method,description,entry_date,created_by,created_at,reversal_for_check_id,reversal_for_entry_id)
        VALUES(?,'charge',?,'',?,?,?,?,?,?)""",
        (payment["customer_id"], payment["amount"], detail, date.today().isoformat(),
         user["username"], now, legacy_check_link, payment["id"]))
    return cur

PERMISSIONS = {
    "checks.view":"مشاهده چک‌ها", "checks.create":"ثبت چک", "checks.edit":"ویرایش چک",
    "checks.delete":"حذف چک", "checks.status":"تغییر وضعیت چک", "checks.image":"بارگذاری تصویر چک",
    "customers.view":"مشاهده مشتریان", "customers.edit":"ویرایش مشتریان", "customers.delete":"حذف یا ادغام مشتریان",
    "accounts.view":"مشاهده حساب مشتریان", "accounts.create":"ثبت گردش حساب", "accounts.export":"خروجی حساب‌ها",
    "reports.view":"مشاهده گزارش‌ها", "reports.export":"خروجی گزارش‌ها", "users.manage":"مدیریت کاربران و مجوزها", "audit.view":"مشاهده تاریخچه"
}
PERMISSION_GROUPS = {
    "checks.": "عملیات چک‌ها",
    "customers.": "عملیات مشتریان",
    "accounts.": "حساب و گردش مالی",
    "reports.": "گزارش‌ها و خروجی‌ها",
    "users.": "مدیریت کاربران",
    "audit.": "سوابق و امنیت"
}
ROLE_DEFAULTS = {
 "manager": set(PERMISSIONS),
 "accounting": {"checks.view","checks.create","checks.edit","checks.status","checks.image","customers.view","customers.edit","accounts.view","accounts.create","accounts.export","reports.view","reports.export"},
 "operator": {"checks.view","checks.create","checks.image","customers.view"}
}
def user_permissions(user, con=None):
    own = con is None
    con = con or db()
    row = con.execute("SELECT id,role FROM users WHERE username=?", (user["username"],)).fetchone()
    if not row:
        if own: con.close()
        return []
    saved = con.execute("SELECT permission_key,allowed FROM user_permissions WHERE user_id=?", (row["id"],)).fetchall()
    result = set(ROLE_DEFAULTS.get(row["role"], set()))
    for x in saved:
        if x["allowed"]: result.add(x["permission_key"])
        else: result.discard(x["permission_key"])
    if row["role"] == "manager": result.update(PERMISSIONS)
    if own: con.close()
    return sorted(result)

def require_permission(user, key):
    if key not in user_permissions(user):
        raise HTTPException(403, "دسترسی لازم برای این عملیات به شما داده نشده است")

def make_token(user):
    payload = {"u": user["username"], "r": user["role"], "exp": int(time.time()) + 60*60*12}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return body + "." + sig

def current_user(authorization: Optional[str] = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "ابتدا وارد سامانه شوید")
    token = authorization[7:]
    try:
        body, sig = token.rsplit(".", 1)
        expected = hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError()
        payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        if payload["exp"] < time.time():
            raise ValueError()
    except Exception:
        raise HTTPException(401, "نشست نامعتبر یا منقضی شده است")
    con = db()
    user = con.execute("SELECT username,display_name,role,active FROM users WHERE username=?", (payload["u"],)).fetchone()
    con.close()
    if not user or not user["active"]:
        raise HTTPException(401, "کاربر غیرفعال است")
    return dict(user)

class LoginIn(BaseModel):
    username: str
    password: str

class CheckIn(BaseModel):
    direction: str
    sayad_id: str = Field(min_length=8, max_length=32)
    check_serial: str = Field(default="", max_length=100)
    amount: int = Field(gt=0)
    due_date: str
    received_date: str
    bank: str = ""
    party_name: str
    issuer_name: str = ""
    issuer_phone: str = ""
    customer_phone: str = ""
    recipient_user: str
    description: str = ""
    check_type: str = "normal"  # normal | guarantee | replacement
    status: str = "registered"
    replaces_check_id: Optional[int] = None

class StatusIn(BaseModel):
    status: str

class StatusCorrectionIn(BaseModel):
    status: str
    reason: str = Field(min_length=5, max_length=1000)

class CustomerUpdate(BaseModel):
    name: str = Field(min_length=1, max_length=160)
    phone: str = Field(default="", max_length=40)
    notes: str = Field(default="", max_length=3000)
    risk_override: str = "auto"

class UserCreate(BaseModel):
    username: str = Field(min_length=3, pattern=r"^[a-zA-Z0-9_.-]+$")
    display_name: str = Field(min_length=1, max_length=100)
    role: str
    password: str = Field(min_length=8)

class UserUpdate(BaseModel):
    username: str = Field(min_length=3, pattern=r"^[a-zA-Z0-9_.-]+$")
    display_name: str = Field(min_length=1, max_length=100)
    role: str
    active: bool
    password: Optional[str] = Field(default=None, min_length=8)

class AccountEntryIn(BaseModel):
    customer_id: int = Field(gt=0)
    entry_type: str
    amount: int = Field(gt=0)
    payment_method: str = ""
    check_id: Optional[int] = None
    description: str = Field(default="", max_length=1000)
    entry_date: str = ""

class CheckUpdate(BaseModel):
    direction: str
    sayad_id: str = Field(min_length=8, max_length=32)
    check_serial: str = Field(default="", max_length=100)
    amount: int = Field(gt=0)
    due_date: str
    bank: str = Field(default="", max_length=100)
    party_name: str = Field(min_length=1, max_length=160)
    recipient_user: str
    description: str = Field(default="", max_length=2000)

@app.get("/")
def home():
    return FileResponse(ROOT / "static" / "index.html")

@app.post("/api/login")
def login(data: LoginIn):
    con = db()
    user = con.execute("SELECT * FROM users WHERE username=? AND active=1", (data.username,)).fetchone()
    con.close()
    if not user or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(401, "نام کاربری یا گذرواژه اشتباه است")
    return {"token": make_token(user), "user": {"username":user["username"],"display_name":user["display_name"],"role":user["role"],"permissions":user_permissions(user)}}

@app.get("/api/me")
def me(user=Depends(current_user)):
    return {**user, "permissions": user_permissions(user)}

@app.get("/api/users")
def users(user=Depends(current_user)):
    con = db()
    rows = con.execute("SELECT username,display_name,role FROM users WHERE active=1 ORDER BY id").fetchall()
    con.close()
    return [dict(r) for r in rows]

@app.get("/api/admin/users")
def admin_users(user=Depends(current_user)):
    if user["role"] != "manager":
        raise HTTPException(403, "فقط مدیر معدن مجاز به مدیریت کاربران است")
    con=db()
    rows=con.execute("SELECT username,display_name,role,active FROM users ORDER BY id").fetchall()
    con.close()
    return [dict(r) for r in rows]

@app.post("/api/admin/users")
def create_user(data: UserCreate, user=Depends(current_user)):
    if user["role"] != "manager":
        raise HTTPException(403, "فقط مدیر معدن مجاز به مدیریت کاربران است")
    if data.role not in ("manager", "accounting", "operator"):
        raise HTTPException(400, "نقش کاربر نامعتبر است")
    username=data.username.strip().lower()
    display_name=data.display_name.strip()
    if not display_name:
        raise HTTPException(400, "نام نمایشی الزامی است")
    con=db()
    try:
        con.execute("INSERT INTO users(username,display_name,role,password_hash,active) VALUES(?,?,?,?,1)",
                    (username,display_name,data.role,hash_password(data.password)))
        log_event(con,user,"ایجاد کاربر","user",None,{"username":username,"role":data.role})
        con.commit()
    except sqlite3.IntegrityError:
        con.close(); raise HTTPException(409,"این نام کاربری قبلاً ثبت شده است")
    con.close()
    return {"message":"کاربر ایجاد شد"}

@app.patch("/api/admin/users/{username}")
def update_user(username: str, data: UserUpdate, user=Depends(current_user)):
    if user["role"] != "manager":
        raise HTTPException(403, "فقط مدیر معدن مجاز به مدیریت کاربران است")
    if data.role not in ("manager", "accounting", "operator"):
        raise HTTPException(400, "نقش کاربر نامعتبر است")
    target=username.strip().lower()
    con=db()
    old=con.execute("SELECT * FROM users WHERE username=?",(target,)).fetchone()
    if not old:
        con.close(); raise HTTPException(404,"کاربر پیدا نشد")
    if target == user["username"] and (not data.active or data.role != "manager"):
        con.close(); raise HTTPException(400,"نمی‌توانید حساب مدیر فعلی را غیرفعال یا نقش آن را تغییر دهید")
    if old["role"] == "manager" and (not data.active or data.role != "manager"):
        managers=con.execute("SELECT COUNT(*) n FROM users WHERE role='manager' AND active=1").fetchone()["n"]
        if managers <= 1:
            con.close(); raise HTTPException(400,"حداقل یک مدیر فعال باید در سامانه باقی بماند")
    display_name=data.display_name.strip()
    new_username=data.username.strip().lower()
    if not display_name:
        con.close(); raise HTTPException(400,"نام نمایشی الزامی است")
    if not new_username:
        con.close(); raise HTTPException(400,"نام کاربری الزامی است")
    if new_username != target and con.execute("SELECT 1 FROM users WHERE username=?",(new_username,)).fetchone():
        con.close(); raise HTTPException(409,"این نام کاربری قبلاً ثبت شده است")
    if data.password:
        con.execute("UPDATE users SET username=?,display_name=?,role=?,active=?,password_hash=? WHERE username=?",
                    (new_username,display_name,data.role,int(data.active),hash_password(data.password),target))
    else:
        con.execute("UPDATE users SET username=?,display_name=?,role=?,active=? WHERE username=?",
                    (new_username,display_name,data.role,int(data.active),target))
    log_event(con,user,"ویرایش کاربر","user",old["id"],{"username_before":target,"username_after":new_username,"role_before":old["role"],"role_after":data.role,"active":bool(data.active),"password_changed":bool(data.password)})
    con.commit(); con.close()
    return {"message":"اطلاعات کاربر به‌روزرسانی شد"}

@app.get("/api/admin/permissions")
def permission_catalog(user=Depends(current_user)):
    require_permission(user, "users.manage")
    return [{"key":k,"label":v,"group":next((g for prefix,g in PERMISSION_GROUPS.items() if k.startswith(prefix)),"سایر")} for k,v in PERMISSIONS.items()]

@app.get("/api/admin/users/{username}/permissions")
def get_user_permissions(username: str, user=Depends(current_user)):
    require_permission(user, "users.manage")
    con=db(); row=con.execute("SELECT * FROM users WHERE username=?",(username.lower(),)).fetchone()
    if not row: con.close(); raise HTTPException(404,"کاربر پیدا نشد")
    result=user_permissions(dict(row),con); role=row["role"]; con.close()
    return {"role":role,"permissions":result}

class PermissionUpdate(BaseModel):
    permissions: list[str]

@app.put("/api/admin/users/{username}/permissions")
def set_user_permissions(username: str, data: PermissionUpdate, user=Depends(current_user)):
    require_permission(user, "users.manage")
    unknown=set(data.permissions)-set(PERMISSIONS)
    if unknown: raise HTTPException(400,"مجوز ناشناخته وجود دارد")
    con=db(); target=con.execute("SELECT id,role FROM users WHERE username=?",(username.lower(),)).fetchone()
    if not target: con.close(); raise HTTPException(404,"کاربر پیدا نشد")
    if target["role"]=="manager" and "users.manage" not in data.permissions:
        con.close(); raise HTTPException(400,"مجوز مدیریت کاربران برای مدیر قابل سلب نیست")
    if target["role"]!="manager" and "users.manage" in data.permissions:
        con.close(); raise HTTPException(400,"مدیریت کاربران فقط برای حساب مدیر معدن قابل واگذاری است")
    defaults=ROLE_DEFAULTS.get(target["role"],set())
    con.execute("DELETE FROM user_permissions WHERE user_id=?",(target["id"],))
    for key in PERMISSIONS:
        con.execute("INSERT INTO user_permissions(user_id,permission_key,allowed) VALUES(?,?,?)",(target["id"],key,int(key in data.permissions)))
    log_event(con,user,"تغییر مجوزهای کاربر","user",target["id"],{"permissions":data.permissions})
    con.commit(); con.close(); return {"message":"مجوزها ذخیره شد"}

@app.post("/api/customers/{customer_id}/merge/{target_id}")
def merge_customers(customer_id:int,target_id:int,user=Depends(current_user)):
    require_permission(user,"customers.delete")
    if customer_id==target_id: raise HTTPException(400,"مبدأ و مقصد یکسان هستند")
    con=db()
    try:
        src=con.execute("SELECT * FROM customers WHERE id=?",(customer_id,)).fetchone()
        dst=con.execute("SELECT * FROM customers WHERE id=?",(target_id,)).fetchone()
        if not src or not dst: raise HTTPException(404,"مشتری پیدا نشد")
        con.execute("UPDATE checks SET party_name=?,updated_at=? WHERE party_name=?",(dst["name"],datetime.utcnow().isoformat(timespec="seconds"),src["name"]))
        con.execute("UPDATE account_entries SET customer_id=? WHERE customer_id=?",(target_id,customer_id))
        con.execute("DELETE FROM customers WHERE id=?",(customer_id,))
        log_event(con,user,"ادغام مشتری تکراری","customer",target_id,{"مشتری ادغام‌شده":src["name"],"مشتری مقصد":dst["name"]})
        con.commit()
    except HTTPException: con.rollback(); con.close(); raise
    except Exception: con.rollback(); con.close(); raise
    con.close(); return {"message":"سوابق مشتری به پرونده مقصد منتقل و مشتری تکراری ادغام شد"}

@app.post("/api/checks")
def create_check(data: CheckIn, user=Depends(current_user)):
    require_permission(user, "checks.create")
    if data.direction not in ("incoming","outgoing"):
        raise HTTPException(400,"نوع چک نامعتبر است")
    if user["role"] == "operator":
        if data.direction != "incoming": raise HTTPException(403,"اپراتور باسکول فقط مجاز به ثبت چک دریافتی است")
        if data.recipient_user != user["username"]: raise HTTPException(403,"اپراتور فقط می‌تواند چک را به نام خودش ثبت کند")
        if data.check_type != "normal": raise HTTPException(403,"اپراتور مجاز به ثبت چک ضمانتی یا جایگزین نیست")
    if data.check_type not in ("normal","guarantee","replacement"):
        raise HTTPException(400,"نوع ثبت چک نامعتبر است")
    if data.status not in ("registered","unregistered"):
        raise HTTPException(400,"وضعیت اولیه چک نامعتبر است")
    party_name = (data.party_name or "").strip()
    recipient_user = (data.recipient_user or "").strip().lower()
    if not party_name:
        raise HTTPException(400, "نام طرف معامله الزامی است")
    sayad_id = validate_sayad_id(data.sayad_id)
    con_check = db()
    recipient = con_check.execute("SELECT username FROM users WHERE username=? AND active=1", (recipient_user,)).fetchone()
    con_check.close()
    if not recipient:
        raise HTTPException(400, "دریافت‌کننده انتخاب‌شده وجود ندارد یا غیرفعال است")
    if (data.check_type == "replacement") != bool(data.replaces_check_id):
        raise HTTPException(400,"برای چک جایگزین باید چک قبلی انتخاب شود")
    try: date.fromisoformat(data.due_date)
    except ValueError: raise HTTPException(400,"تاریخ سررسید نامعتبر است")
    try: date.fromisoformat(data.received_date)
    except (TypeError, ValueError): raise HTTPException(400,"تاریخ دریافت چک نامعتبر است")
    now=datetime.utcnow().isoformat(timespec="seconds"); con=db()
    try:
        old=None
        if data.replaces_check_id:
            old=con.execute("SELECT * FROM checks WHERE id=?",(data.replaces_check_id,)).fetchone()
            if not old: raise HTTPException(404,"چک قبلی برای جایگزینی پیدا نشد")
            if old["status"] in ("replaced","paid","returned","cancelled") or old["replaced_by_id"]:
                raise HTTPException(409,"این چک قبلاً تعیین‌تکلیف شده یا جایگزین دارد")
            if old["direction"] != data.direction or old["check_type"] == "guarantee":
                raise HTTPException(400,"چک جایگزین باید هم‌جهت با چک عادی قبلی باشد")
            if old["party_name"].strip() != data.party_name.strip():
                raise HTTPException(400,"طرف معامله چک جایگزین باید با چک قبلی یکسان باشد")
        con.execute("INSERT OR IGNORE INTO customers(name,phone,created_at,updated_at) VALUES(?,?,?,?)",(data.party_name.strip(),data.customer_phone.strip(),now,now))
        if data.customer_phone.strip(): con.execute("UPDATE customers SET phone=?,updated_at=? WHERE name=? AND (phone='' OR phone IS NULL)",(data.customer_phone.strip(),now,party_name))
        cur=con.execute("""INSERT INTO checks(direction,sayad_id,check_serial,amount,due_date,bank,party_name,recipient_user,description,created_by,created_at,updated_at,check_type,replaces_check_id,issuer_name,issuer_phone,customer_phone,status,received_date)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",(data.direction,sayad_id,data.check_serial.strip(),data.amount,data.due_date,data.bank.strip(),party_name,recipient_user,data.description.strip(),user["username"],now,now,"normal" if data.check_type=="replacement" else data.check_type,data.replaces_check_id,data.issuer_name.strip(),data.issuer_phone.strip(),data.customer_phone.strip(),data.status,data.received_date))
        check_id=cur.lastrowid
        if old:
            con.execute("UPDATE checks SET status='replaced',replaced_by_id=?,updated_at=? WHERE id=?",(check_id,now,old["id"]))
            log_event(con,user,"جایگزینی چک","check",old["id"],{"چک قبلی":old["sayad_id"],"چک جدید":data.sayad_id.strip(),"شناسه رکورد جدید":check_id})
        log_event(con,user,"ثبت چک","check",check_id,{"شناسه صیادی":sayad_id,"مبلغ":data.amount,"طرف معامله":party_name,"نوع":data.check_type,"چک قبلی":data.replaces_check_id})
        con.commit()
    except HTTPException:
        con.rollback(); con.close(); raise
    except sqlite3.IntegrityError:
        con.rollback(); con.close(); raise HTTPException(409,"این شناسه صیادی قبلاً ثبت شده است")
    con.close(); return {"id":check_id,"message":"چک ثبت شد"}

@app.get("/api/checks")
def list_checks(q: str = "", direction: str = "", status: str = "", user=Depends(current_user)):
    require_permission(user, "checks.view")
    sql = "SELECT * FROM checks WHERE 1=1"
    args = []
    if q:
        sql += " AND (sayad_id LIKE ? OR party_name LIKE ? OR bank LIKE ? OR description LIKE ?)"
        args += [f"%{q}%"]*4
    if direction in ("incoming","outgoing"):
        sql += " AND direction=?"; args.append(direction)
    if status:
        sql += " AND status=?"; args.append(status)
    # اپراتور باسکول باید فهرست کامل چک‌ها را ببیند؛ دسترسی مالی همچنان جداگانه محدود است.
    sql += " ORDER BY due_date ASC, id DESC"
    con = db(); rows = con.execute(sql,args).fetchall(); con.close()
    return [dict(r) for r in rows]

@app.get("/api/check-search/customers")
def search_check_customers(user=Depends(current_user)):
    require_permission(user, "checks.view")
    con = db()
    rows = con.execute("""SELECT name FROM customers
        UNION SELECT DISTINCT party_name AS name FROM checks
        WHERE party_name IS NOT NULL AND TRIM(party_name)<>''
        ORDER BY name COLLATE NOCASE""").fetchall()
    con.close()
    return [r["name"] for r in rows if r["name"]]


@app.get("/api/check-search/live")
def live_check_search(q: str = "", customer: str = "", payment_status: str = "all",
                     from_date: str = "", to_date: str = "", user=Depends(current_user)):
    """جست‌وجوی زنده و رتبه‌بندی نتایج بر اساس میزان تطبیق."""
    require_permission(user, "checks.view")
    if payment_status not in ("all", "paid", "unpaid"):
        raise HTTPException(400, "فیلتر وضعیت وصول نامعتبر است")
    for value, label in ((from_date, "از تاریخ"), (to_date, "تا تاریخ")):
        if value:
            try:
                date.fromisoformat(value)
            except ValueError:
                raise HTTPException(400, f"{label} نامعتبر است")
    if from_date and to_date and from_date > to_date:
        raise HTTPException(400, "تاریخ شروع نباید بعد از تاریخ پایان باشد")

    digit_map = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
    def norm(value):
        value = str(value or "").translate(digit_map).strip().lower()
        value = value.replace("ي", "ی").replace("ك", "ک").replace("ۀ", "ه").replace("ة", "ه")
        return "".join(value.split()).replace("\u200c", "")
    def compact(value):
        return "".join(ch for ch in norm(value) if ch.isalnum())

    term = norm(q)
    key = compact(term)
    # وقتی عبارت جست‌وجو خالی است، فیلتر مشتری به‌تنهایی باید نتایج را برگرداند.
    if not key and not customer and payment_status == "all" and not from_date and not to_date:
        return []
    con = db()
    rows = con.execute("SELECT * FROM checks WHERE status<>'replaced'").fetchall()
    con.close()
    matches = []
    for row in rows:
        x = dict(row)
        # نام مشتری ممکن است با فاصله، نیم‌فاصله یا شکل عربی/فارسی حروف ذخیره شده باشد.
        if customer:
            selected_customer = compact(customer)
            # بعضی سوابق قدیمی نام شرکت را در فیلدهای دیگر مشخصات طرف ثبت کرده‌اند.
            # فیلتر مشتری باید همان دامنه جست‌وجوی متنی را پوشش دهد تا انتخاب از فهرست
            # مشتریان با جست‌وجوی دستی نتیجه متفاوتی نداشته باشد.
            customer_fields = (
                x.get("party_name"), x.get("issuer_name"), x.get("description"),
                x.get("recipient_user")
            )
            if not selected_customer or not any(
                selected_customer in compact(value) for value in customer_fields
            ):
                continue
        if payment_status == "paid" and x.get("status") != "paid":
            continue
        if payment_status == "unpaid" and x.get("status") == "paid":
            continue
        due = x.get("due_date") or ""
        if from_date and due < from_date:
            continue
        if to_date and due > to_date:
            continue
        fields = [
            ("sayad_id", compact(x.get("sayad_id"))),
            ("check_serial", compact(x.get("check_serial"))),
            ("amount", compact(x.get("amount"))),
            ("party_name", compact(x.get("party_name"))),
            ("issuer_name", compact(x.get("issuer_name"))),
            ("bank", compact(x.get("bank"))),
            ("description", compact(x.get("description"))),
            ("issuer_phone", compact(x.get("issuer_phone"))),
            ("customer_phone", compact(x.get("customer_phone"))),
        ]
        score = 1 if not key else 0
        if key:
            for field, value in fields:
                if not value or key not in value:
                    continue
                if value == key:
                    score = max(score, 100 if field in ("sayad_id", "check_serial", "amount") else 95)
                elif value.startswith(key):
                    score = max(score, 85 if field in ("sayad_id", "check_serial", "amount") else 75)
                else:
                    score = max(score, 65 if field in ("sayad_id", "check_serial", "amount") else 55)
        if score:
            x["_match_score"] = score
            matches.append(x)
    matches.sort(key=lambda x: (-x["_match_score"], x.get("due_date") or "", -int(x.get("id") or 0)))
    for x in matches:
        x.pop("_match_score", None)
    return matches[:100]


@app.get("/api/check-search")
def search_checks(q: str = "", customer: str = "", payment_status: str = "all",
                  from_date: str = "", to_date: str = "", user=Depends(current_user)):
    require_permission(user, "checks.view")
    for value, label in ((from_date, "از تاریخ"), (to_date, "تا تاریخ")):
        if value:
            try: date.fromisoformat(value)
            except ValueError: raise HTTPException(400, f"{label} نامعتبر است")
    if from_date and to_date and from_date > to_date:
        raise HTTPException(400, "تاریخ شروع نباید بعد از پایان باشد")
    if payment_status not in ("all", "paid", "unpaid"):
        raise HTTPException(400, "وضعیت وصول نامعتبر است")
    def digits(v):
        table=str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩","01234567890123456789")
        return "".join(ch for ch in str(v or "").translate(table) if ch.isdigit())
    term=q.strip()
    td=digits(term)
    tt=term.translate(str.maketrans("ي","ی")).translate(str.maketrans("ك","ک")).casefold()
    sql="SELECT * FROM checks WHERE 1=1"
    args=[]
    fields=["sayad_id","check_serial","party_name","issuer_name","bank","description"]
    clauses=[]
    if tt:
        clauses += [f"LOWER(COALESCE(CAST({f} AS TEXT),'')) LIKE ?" for f in fields]
        args += [f"%{tt}%"]*len(fields)
    if td:
        numeric=["sayad_id","check_serial","amount","issuer_phone","customer_phone"]
        clauses += [f"REPLACE(REPLACE(REPLACE(REPLACE(COALESCE(CAST({f} AS TEXT),''),',',''),'٬',''),'،',''),' ','') LIKE ?" for f in numeric]
        args += [f"%{td}%"]*len(numeric)
    if clauses: sql+=" AND ("+" OR ".join(clauses)+")"
    if customer: sql+=" AND party_name LIKE ?"; args.append("%"+customer+"%")
    if payment_status=="paid": sql+=" AND status='paid'"
    elif payment_status=="unpaid": sql+=" AND status<>'paid'"
    if from_date: sql+=" AND due_date>=?"; args.append(from_date)
    if to_date: sql+=" AND due_date<=?"; args.append(to_date)
    con=db()
    rows=[dict(r) for r in con.execute(sql,args).fetchall()]
    con.close()
    if tt or td:
        def rank(r):
            vals=[digits(r.get("sayad_id")),digits(r.get("check_serial")),digits(r.get("amount")),digits(r.get("issuer_phone")),digits(r.get("customer_phone"))]
            score=999
            if td:
                for i,v in enumerate(vals):
                    if v==td: score=min(score,i)
                    elif v.startswith(td): score=min(score,10+i)
                    elif td in v: score=min(score,20+i)
            texts=[str(r.get(f) or "").casefold() for f in fields]
            if tt:
                for i,v in enumerate(texts):
                    if v==tt: score=min(score,30+i)
                    elif v.startswith(tt): score=min(score,40+i)
                    elif tt in v: score=min(score,50+i)
            return score
        rows.sort(key=rank)
    return rows


@app.get("/api/customers")
def list_customers(user=Depends(current_user)):
    require_permission(user, "customers.view")
    con = db()
    rows = con.execute("""SELECT c.*,
        COUNT(k.id) AS check_count,
        COALESCE(SUM(CASE WHEN k.status='returned' THEN 1 ELSE 0 END),0) AS returned_count,
        COALESCE(SUM(CASE WHEN k.due_date < ? AND k.status NOT IN ('paid','returned','cancelled') THEN 1 ELSE 0 END),0) AS overdue_count,
        COALESCE(SUM(CASE WHEN k.direction='incoming' THEN k.amount ELSE 0 END),0) AS incoming_amount,
        COALESCE(SUM(CASE WHEN k.direction='outgoing' THEN k.amount ELSE 0 END),0) AS outgoing_amount
        FROM customers c LEFT JOIN checks k ON k.party_name=c.name
            AND k.check_type='normal' AND k.status<>'replaced'
        GROUP BY c.id ORDER BY c.name COLLATE NOCASE""",
        (date.today().isoformat(),)).fetchall()
    result=[]
    for r in rows:
        x=dict(r)
        if x['risk_override'] != 'auto': risk=x['risk_override']
        elif x['returned_count'] > 0: risk='red'
        elif x['overdue_count'] > 0: risk='yellow'
        else: risk='green'
        x['risk']=risk
        result.append(x)
    con.close()
    return result

@app.patch("/api/customers/{customer_id}")
def update_customer(customer_id: int, data: CustomerUpdate, user=Depends(current_user)):
    require_permission(user, "customers.edit")
    if user["role"] == "operator":
        raise HTTPException(403, "اپراتور باسکول اجازه ویرایش پرونده مشتری را ندارد")
    name = data.name.strip()
    if not name:
        raise HTTPException(400, "نام مشتری الزامی است")
    if data.risk_override not in ('auto','green','yellow','red'):
        raise HTTPException(400, "وضعیت مشتری نامعتبر است")
    con=db()
    try:
        existing=con.execute("SELECT * FROM customers WHERE id=?",(customer_id,)).fetchone()
        if not existing:
            raise HTTPException(404,"مشتری پیدا نشد")
        duplicate=con.execute("SELECT id FROM customers WHERE name=? AND id<>?",(name,customer_id)).fetchone()
        if duplicate:
            raise HTTPException(409,"مشتری دیگری با این نام وجود دارد؛ ابتدا سوابق را بررسی کنید")
        now=datetime.utcnow().isoformat(timespec='seconds')
        con.execute("UPDATE customers SET name=?,phone=?,notes=?,risk_override=?,updated_at=? WHERE id=?",
            (name,data.phone.strip(),data.notes.strip(),data.risk_override,now,customer_id))
        if name != existing['name']:
            con.execute("UPDATE checks SET party_name=?,updated_at=? WHERE party_name=?",(name,now,existing['name']))
        log_event(con, user, "ویرایش پرونده مشتری", "customer", customer_id,
                  {"قبل": {"name": existing["name"], "phone": existing["phone"], "risk_override": existing["risk_override"]},
                   "بعد": {"name": name, "phone": data.phone.strip(), "risk_override": data.risk_override}})
        con.commit()
    except HTTPException:
        con.rollback(); con.close(); raise
    except sqlite3.IntegrityError:
        con.rollback(); con.close(); raise HTTPException(409,"نام مشتری تکراری است")
    con.close()
    return {"message":"پرونده مشتری با موفقیت ویرایش شد"}

@app.patch("/api/checks/{check_id}")
def update_check(check_id: int, data: CheckUpdate, user=Depends(current_user)):
    require_permission(user, "checks.edit")
    if user["role"] == "operator":
        raise HTTPException(403, "اپراتور باسکول اجازه ویرایش چک را ندارد")
    if data.direction not in ("incoming", "outgoing"):
        raise HTTPException(400, "نوع چک نامعتبر است")
    try:
        date.fromisoformat(data.due_date)
    except ValueError:
        raise HTTPException(400, "تاریخ سررسید نامعتبر است")
    sayad=validate_sayad_id(data.sayad_id)
    party=data.party_name.strip()
    recipient=data.recipient_user.strip().lower()
    if not party or not recipient:
        raise HTTPException(400, "طرف معامله و دریافت‌کننده الزامی هستند")
    recipient_con=db()
    recipient_row=recipient_con.execute("SELECT username FROM users WHERE username=? AND active=1",(recipient,)).fetchone()
    recipient_con.close()
    if not recipient_row:
        raise HTTPException(400, "دریافت‌کننده انتخاب‌شده وجود ندارد یا غیرفعال است")
    con=db()
    try:
        old=con.execute("SELECT * FROM checks WHERE id=?",(check_id,)).fetchone()
        if not old:
            raise HTTPException(404,"چک پیدا نشد")
        if old["status"] == "replaced" or old["replaced_by_id"]:
            raise HTTPException(409,"این چک بخشی از زنجیره جایگزینی است و ویرایش مستقیم آن مجاز نیست")
        linked=con.execute("SELECT id FROM account_entries WHERE check_id=?",(check_id,)).fetchone()
        if linked and (data.direction != old["direction"] or data.amount != old["amount"] or party != old["party_name"]):
            raise HTTPException(409,"این چک در تسویه حساب مشتری استفاده شده است؛ جهت، مبلغ و طرف معامله آن قابل تغییر نیست")
        dup=con.execute("SELECT id FROM checks WHERE sayad_id=? AND id<>?",(sayad,check_id)).fetchone()
        if dup:
            raise HTTPException(409,"این شناسه صیادی برای چک دیگری ثبت شده است")
        now=datetime.utcnow().isoformat(timespec='seconds')
        con.execute("INSERT OR IGNORE INTO customers(name,created_at,updated_at) VALUES(?,?,?)",(party,now,now))
        con.execute("""UPDATE checks SET direction=?,sayad_id=?,check_serial=?,amount=?,due_date=?,bank=?,party_name=?,recipient_user=?,description=?,updated_at=? WHERE id=?""",
            (data.direction,sayad,data.check_serial.strip(),data.amount,data.due_date,data.bank.strip(),party,recipient,data.description.strip(),now,check_id))
        log_event(con, user, "ویرایش چک", "check", check_id,
                  {"قبل": {"sayad_id": old["sayad_id"], "amount": old["amount"], "due_date": old["due_date"], "status": old["status"]},
                   "بعد": {"sayad_id": sayad, "amount": data.amount, "due_date": data.due_date, "status": old["status"]}})
        con.commit()
    except HTTPException:
        con.rollback(); con.close(); raise
    except sqlite3.IntegrityError:
        con.rollback(); con.close(); raise HTTPException(409,"اطلاعات چک با سوابق موجود تداخل دارد")
    con.close()
    return {"message":"اطلاعات چک با موفقیت ویرایش شد"}

@app.post("/api/checks/{check_id}/image")
async def upload_image(check_id: int, file: UploadFile = File(...), user=Depends(current_user)):
    require_permission(user, "checks.image")
    if file.content_type not in ("image/jpeg","image/png","image/webp"):
        raise HTTPException(400, "فقط تصویر JPG، PNG یا WEBP مجاز است")
    data = await file.read()
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(400, "حداکثر حجم تصویر ۱۰ مگابایت است")
    con = db()
    row = con.execute("SELECT id,created_by FROM checks WHERE id=?", (check_id,)).fetchone()
    if not row:
        con.close(); raise HTTPException(404, "چک پیدا نشد")
    if user["role"] == "operator" and row["created_by"] != user["username"]:
        con.close(); raise HTTPException(403, "فقط مجاز به بارگذاری تصویر چک‌های ثبت‌شده توسط خودتان هستید")
    ext = {"image/jpeg":".jpg","image/png":".png","image/webp":".webp"}[file.content_type]
    name = f"check_{check_id}_{secrets.token_hex(5)}{ext}"
    path = UPLOAD_DIR / name
    path.write_bytes(data)
    con.execute("UPDATE checks SET image_path=?, updated_at=? WHERE id=?", (str(path.relative_to(ROOT)),datetime.utcnow().isoformat(timespec="seconds"),check_id))
    log_event(con, user, "بارگذاری تصویر چک", "check", check_id, {"filename": file.filename or name})
    con.commit(); con.close()
    return {"message":"تصویر ذخیره شد"}

@app.patch("/api/checks/{check_id}/status")
def update_status(check_id: int, data: StatusIn, user=Depends(current_user)):
    require_permission(user, "checks.status")
    allowed = {"unregistered","registered","held","endorsed","deposited","paid","returned","cancelled"}
    if data.status not in allowed:
        raise HTTPException(400, "وضعیت نامعتبر است")
    if user["role"] == "operator":
        raise HTTPException(403, "اپراتور باسکول اجازه تغییر وضعیت چک را ندارد")
    con = db()
    con.execute("BEGIN IMMEDIATE")
    old = con.execute("SELECT status,replaced_by_id,party_name,sayad_id FROM checks WHERE id=?", (check_id,)).fetchone()
    if not old:
        con.close(); raise HTTPException(404, "چک پیدا نشد")
    if old["status"] == "replaced" or old["replaced_by_id"]:
        con.close(); raise HTTPException(409, "چک تعویض‌شده قابل تغییر وضعیت نیست")
    now = datetime.utcnow().isoformat(timespec="seconds")
    cur = con.execute("UPDATE checks SET status=?,updated_at=? WHERE id=?",
                      (data.status, now, check_id))
    # اگر چک از وضعیت وصول‌شده خارج شود، سند تسویه فعال به‌صورت اصلاحی معکوس می‌شود.
    if old["status"] == "paid" and data.status != "paid":
        reversal = reverse_active_check_settlement(con, check_id, old["sayad_id"], user, now, "تغییر وضعیت چک")
        if reversal:
            log_event(con, user, "برگشت خودکار تسویه پس از تغییر وضعیت چک", "account_entry", reversal.lastrowid,
                      {"شناسه چک": old["sayad_id"], "وضعیت جدید": data.status})
    # وصول چک دریافتی: مبلغ به‌صورت خودکار به‌عنوان پرداخت مشتری در گردش حساب ثبت می‌شود.
    # شناسه یکتای check_id مانع ثبت دوباره یک چک در گردش حساب است.
    if data.status == "paid" and old["status"] != "paid":
        chk = con.execute("SELECT id,direction,check_type,amount,party_name,status FROM checks WHERE id=?", (check_id,)).fetchone()
        if chk["direction"] == "incoming" and chk["check_type"] == "normal":
            customer = con.execute("SELECT id FROM customers WHERE name=?", (chk["party_name"].strip(),)).fetchone()
            if not customer:
                now_customer = datetime.utcnow().isoformat(timespec="seconds")
                con.execute("INSERT OR IGNORE INTO customers(name,phone,created_at,updated_at) VALUES(?,?,?,?)",
                            (chk["party_name"].strip(), "", now_customer, now_customer))
                customer = con.execute("SELECT id FROM customers WHERE name=?", (chk["party_name"].strip(),)).fetchone()
            entry = add_check_settlement(con, check_id, customer["id"], chk["amount"],
                f"وصول چک دریافتی {old['sayad_id']}", user, now)
            if entry:
                log_event(con, user, "ثبت خودکار وصول چک در گردش حساب مشتری", "account_entry", entry.lastrowid,
                          {"مشتری": chk["party_name"], "شناسه چک": old["sayad_id"], "مبلغ": chk["amount"]})
    # برگشت هر تسویه فعال با شناسه همان سند پرداخت انجام می‌شود؛ برگشت‌های بعدی نیز مستقل‌اند.
    if data.status in ("returned", "cancelled") and old["status"] not in ("returned", "cancelled"):
        reversal = reverse_active_check_settlement(con, check_id, old["sayad_id"], user, now)
        if reversal:
            log_event(con, user, "برگشت خودکار تسویه چک", "account_entry", reversal.lastrowid,
                      {"شناسه چک": old["sayad_id"], "مبلغ بدهی مجدد": con.execute("SELECT amount FROM account_entries WHERE id=?", (reversal.lastrowid,)).fetchone()["amount"]})
    log_event(con, user, "تغییر وضعیت چک", "check", check_id, {"قبل": old["status"], "بعد": data.status})
    con.commit(); con.close()
    return {"message":"وضعیت به‌روزرسانی شد"}


@app.post("/api/checks/{check_id}/correct-status")
def correct_final_status(check_id: int, data: StatusCorrectionIn, user=Depends(current_user)):
    """اصلاح کنترل‌شده وضعیت نهایی همراه با ثبت سند اصلاحی در دفتر مشتری."""
    require_permission(user, "checks.status")
    if user["role"] not in ("manager", "accounting"):
        raise HTTPException(403, "اصلاح وضعیت نهایی فقط برای مدیر و حسابداری مجاز است")
    allowed = {"unregistered", "registered", "held", "endorsed", "deposited", "paid", "returned", "cancelled"}
    if data.status not in allowed:
        raise HTTPException(400, "وضعیت مقصد نامعتبر است")
    reason = data.reason.strip()
    if len(reason) < 5:
        raise HTTPException(400, "دلیل اصلاح باید حداقل ۵ نویسه باشد")

    con = db()
    try:
        con.execute("BEGIN IMMEDIATE")
        chk = con.execute("SELECT id,direction,check_type,status,amount,party_name,sayad_id,replaced_by_id FROM checks WHERE id=?", (check_id,)).fetchone()
        if not chk:
            raise HTTPException(404, "چک پیدا نشد")
        if chk["status"] == "replaced" or chk["replaced_by_id"]:
            raise HTTPException(409, "چک تعویض‌شده قابل اصلاح نیست")
        if chk["status"] not in ("paid", "returned", "cancelled"):
            raise HTTPException(409, "این چک وضعیت نهایی ندارد؛ از تغییر وضعیت عادی استفاده کنید")
        if chk["status"] == data.status:
            raise HTTPException(400, "وضعیت انتخابی با وضعیت فعلی یکسان است")

        now = datetime.utcnow().isoformat(timespec="seconds")
        today = date.today().isoformat()
        # با هر رفت‌وبرگشت وضعیت، فقط تسویه فعال همان چک معکوس یا دوباره ایجاد می‌شود.
        if chk["status"] == "paid" and data.status != "paid":
            reversal_entry = reverse_active_check_settlement(con, check_id, chk["sayad_id"], user, now, reason)
            if reversal_entry:
                log_event(con, user, "ثبت سند اصلاحی معکوس وصول چک", "account_entry", reversal_entry.lastrowid,
                          {"شناسه چک": chk["sayad_id"], "دلیل": reason, "مبلغ": con.execute("SELECT amount FROM account_entries WHERE id=?", (reversal_entry.lastrowid,)).fetchone()["amount"]})

        if data.status == "paid" and chk["status"] != "paid" and chk["direction"] == "incoming" and chk["check_type"] == "normal":
            customer = con.execute("SELECT id FROM customers WHERE name=?", (chk["party_name"].strip(),)).fetchone()
            if not customer:
                con.execute("INSERT OR IGNORE INTO customers(name,phone,created_at,updated_at) VALUES(?,?,?,?)",
                            (chk["party_name"].strip(), "", now, now))
                customer = con.execute("SELECT id FROM customers WHERE name=?", (chk["party_name"].strip(),)).fetchone()
            payment_entry = add_check_settlement(con, check_id, customer["id"], chk["amount"],
                f"سند اصلاحی وصول چک {chk['sayad_id']}؛ دلیل: {reason}", user, now)
            if payment_entry:
                log_event(con, user, "ثبت سند اصلاحی وصول چک", "account_entry", payment_entry.lastrowid,
                          {"مشتری": chk["party_name"], "شناسه چک": chk["sayad_id"], "دلیل": reason, "مبلغ": chk["amount"]})

        con.execute("UPDATE checks SET status=?,updated_at=? WHERE id=?", (data.status, now, check_id))
        log_event(con, user, "اصلاح وضعیت نهایی چک", "check", check_id,
                  {"قبل": chk["status"], "بعد": data.status, "دلیل": reason})
        con.commit()
        return {"message": "وضعیت چک اصلاح شد و سند اصلاحی در گردش حساب ثبت شد."}
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()

@app.get("/api/audit")
def audit_logs(limit: int = 100, user=Depends(current_user)):
    require_permission(user, "audit.view")
    if user["role"] != "manager":
        raise HTTPException(403, "فقط مدیر معدن مجاز به مشاهده تاریخچه فعالیت‌ها است")
    limit = max(1, min(limit, 300))
    con = db()
    rows = con.execute("""SELECT username,display_name,action,entity_type,entity_id,details,created_at
        FROM audit_logs ORDER BY id DESC LIMIT ?""", (limit,)).fetchall()
    con.close()
    result=[]
    for row in rows:
        item=dict(row)
        try:
            stamp=datetime.fromisoformat(item["created_at"])
            if stamp.tzinfo is None:
                stamp=stamp.replace(tzinfo=timezone.utc)
            item["created_at_local"]=stamp.astimezone().isoformat(timespec="seconds")
        except Exception:
            item["created_at_local"]=item["created_at"]
        result.append(item)
    return result

@app.get("/api/summary")
def summary(user=Depends(current_user)):
    require_permission(user, "checks.view")
    con=db()
    own_clause = " WHERE created_by=? AND check_type='normal' AND status<>'replaced'" if user["role"] == "operator" else " WHERE check_type='normal' AND status<>'replaced'"
    own_args = (user["username"],) if user["role"] == "operator" else ()
    total=con.execute("SELECT direction,status,COUNT(*) n,COALESCE(SUM(amount),0) amount FROM checks"+own_clause+" GROUP BY direction,status", own_args).fetchall()
    today=date.today().isoformat()
    due=con.execute("SELECT COUNT(*) n FROM checks WHERE check_type='normal' AND status<>'replaced' AND due_date<=? AND status NOT IN ('paid','returned','cancelled')"+(" AND created_by=?" if own_args else ""), (today,)+own_args).fetchone()["n"]
    due_soon=con.execute("SELECT COUNT(*) n FROM checks WHERE check_type='normal' AND status<>'replaced' AND due_date>? AND due_date<=? AND status NOT IN ('paid','returned','cancelled')"+(" AND created_by=?" if own_args else ""), (today,(date.today()+__import__('datetime').timedelta(days=3)).isoformat())+own_args).fetchone()["n"]
    overdue=con.execute("SELECT COUNT(*) n FROM checks WHERE check_type='normal' AND status<>'replaced' AND due_date<? AND status NOT IN ('paid','returned','cancelled')"+(" AND created_by=?" if own_args else ""), (today,)+own_args).fetchone()["n"]
    con.close()
    return {"groups":[dict(x) for x in total],"due_or_overdue":due,"due_soon":due_soon,"overdue":overdue}


@app.get("/api/guarantees")
def list_guarantees(user=Depends(current_user)):
    require_permission(user, "checks.view")
    con=db(); sql="SELECT * FROM checks WHERE check_type='guarantee'"; args=[]
    if user["role"]=="operator": sql+=" AND created_by=?"; args.append(user["username"])
    rows=con.execute(sql+" ORDER BY due_date,id",args).fetchall(); con.close()
    return [dict(x) for x in rows]

@app.get("/api/replacements")
def list_replacements(user=Depends(current_user)):
    require_permission(user, "checks.view")
    con=db(); sql="SELECT old.id old_id,old.sayad_id old_sayad_id,old.amount old_amount,old.due_date old_due_date,old.party_name,old.status old_status,new.id new_id,new.sayad_id new_sayad_id,new.amount new_amount,new.due_date new_due_date,new.status new_status FROM checks old JOIN checks new ON new.id=old.replaced_by_id"; args=[]
    if user["role"]=="operator": sql+=" WHERE old.created_by=? OR new.created_by=?"; args.extend([user["username"],user["username"]])
    rows=con.execute(sql+" ORDER BY new.created_at DESC",args).fetchall(); con.close()
    return [dict(x) for x in rows]


@app.get("/api/accounts/customers")
def account_customers(user=Depends(current_user)):
    require_permission(user, "accounts.view")
    if user["role"] not in ("manager", "accounting"):
        raise HTTPException(403, "دسترسی به حساب مشتریان فقط برای مدیر و حسابداری مجاز است")
    con=db()
    rows=con.execute("""SELECT c.id,c.name,c.phone,
        COALESCE(SUM(CASE WHEN e.entry_type='charge' THEN e.amount ELSE -e.amount END),0) AS balance,
        COALESCE(SUM(CASE WHEN e.entry_type='charge' THEN e.amount ELSE 0 END),0) AS total_charges,
        COALESCE(SUM(CASE WHEN e.entry_type='payment' THEN e.amount ELSE 0 END),0) AS total_payments,
        COUNT(e.id) AS entry_count
        FROM customers c LEFT JOIN account_entries e ON e.customer_id=c.id
        GROUP BY c.id ORDER BY c.name COLLATE NOCASE""").fetchall()
    con.close(); return [dict(r) for r in rows]

@app.get("/api/accounts/{customer_id}")
def account_customer_detail(customer_id: int, user=Depends(current_user)):
    require_permission(user, "accounts.view")
    if user["role"] not in ("manager", "accounting"):
        raise HTTPException(403, "دسترسی به گردش حساب فقط برای مدیر و حسابداری مجاز است")
    con=db(); customer=con.execute("SELECT id,name,phone FROM customers WHERE id=?",(customer_id,)).fetchone()
    if not customer:
        con.close(); raise HTTPException(404,"مشتری پیدا نشد")
    rows=con.execute("""SELECT e.*,u.display_name, k.sayad_id FROM account_entries e
        LEFT JOIN users u ON u.username=e.created_by LEFT JOIN checks k ON k.id=e.check_id
        WHERE e.customer_id=? ORDER BY e.entry_date DESC,e.id DESC""",(customer_id,)).fetchall()
    balance=con.execute("SELECT COALESCE(SUM(CASE WHEN entry_type='charge' THEN amount ELSE -amount END),0) b FROM account_entries WHERE customer_id=?",(customer_id,)).fetchone()["b"]
    con.close(); return {"customer":dict(customer),"balance":balance,"entries":[dict(r) for r in rows]}

@app.get("/api/accounts/export/balances.xlsx")
def export_account_balances_xlsx(user=Depends(current_user)):
    require_permission(user, "accounts.export")
    """خروجی مانده و گردش کلی همه مشتریان؛ فقط مدیر و حسابداری."""
    if user["role"] not in ("manager", "accounting"):
        raise HTTPException(403, "دسترسی به گزارش حساب مشتریان مجاز نیست")
    if user["role"] == "operator":
        raise HTTPException(403, "دسترسی به گزارش‌های مالی برای اپراتور باسکول مجاز نیست")
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
    except ImportError:
        raise HTTPException(500, "کتابخانه خروجی اکسل نصب نیست")
    con=db()
    rows=con.execute("""SELECT c.name,c.phone,
        COALESCE(SUM(CASE WHEN e.entry_type='charge' THEN e.amount ELSE 0 END),0) total_charges,
        COALESCE(SUM(CASE WHEN e.entry_type='payment' THEN e.amount ELSE 0 END),0) total_payments,
        COALESCE(SUM(CASE WHEN e.entry_type='charge' THEN e.amount ELSE -e.amount END),0) balance,
        COUNT(e.id) entry_count
        FROM customers c LEFT JOIN account_entries e ON e.customer_id=c.id
        GROUP BY c.id ORDER BY c.name COLLATE NOCASE""").fetchall()
    con.close()
    wb=Workbook(); ws=wb.active; ws.title="مانده مشتریان"; ws.sheet_view.rightToLeft=True
    ws.append(["گزارش مانده حساب مشتریان معدن"]); ws.append(["واحد مبالغ: ریال"]); ws.append([])
    ws.append(["ردیف","نام مشتری","تلفن","جمع بدهکار","جمع بستانکار","مانده حساب","تعداد گردش"])
    for i,r in enumerate(rows,1): ws.append([i,r["name"],r["phone"] or "",int(r["total_charges"]),int(r["total_payments"]),int(r["balance"]),int(r["entry_count"])])
    for cell in ws[1]: cell.font=Font(bold=True,color="FFFFFF",size=14); cell.fill=PatternFill("solid",fgColor="17394A")
    for cell in ws[4]: cell.font=Font(bold=True,color="FFFFFF"); cell.fill=PatternFill("solid",fgColor="176B87")
    for row in ws.iter_rows():
        for cell in row: cell.alignment=Alignment(horizontal="right",vertical="center")
    for i,w in enumerate([8,28,18,20,20,20,14],1): ws.column_dimensions[get_column_letter(i)].width=w
    ws.freeze_panes="A5"; ws.auto_filter.ref=f"A4:G{ws.max_row}"
    out=io.BytesIO(); wb.save(out); out.seek(0)
    return StreamingResponse(out,media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",headers={"Content-Disposition":"attachment; filename=customer_balances.xlsx"})

@app.get("/api/accounts/{customer_id}/export.xlsx")
def export_account_statement_xlsx(customer_id: int, from_date: str = "", to_date: str = "", user=Depends(current_user)):
    require_permission(user, "accounts.export")
    """خروجی اکسل گردش یک مشتری با مانده اول و پایان دوره."""
    if user["role"] not in ("manager", "accounting"):
        raise HTTPException(403, "دسترسی به گردش حساب مجاز نیست")
    for value in (from_date,to_date):
        if value:
            try: date.fromisoformat(value)
            except ValueError: raise HTTPException(400,"تاریخ گزارش نامعتبر است")
    if from_date and to_date and from_date>to_date: raise HTTPException(400,"تاریخ شروع بعد از پایان است")
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
    except ImportError:
        raise HTTPException(500,"کتابخانه خروجی اکسل نصب نیست")
    con=db(); customer=con.execute("SELECT id,name,phone FROM customers WHERE id=?",(customer_id,)).fetchone()
    if not customer: con.close(); raise HTTPException(404,"مشتری پیدا نشد")
    entries=con.execute("""SELECT e.*,u.display_name,k.sayad_id FROM account_entries e
        LEFT JOIN users u ON u.username=e.created_by LEFT JOIN checks k ON k.id=e.check_id
        WHERE e.customer_id=? ORDER BY e.entry_date,e.id""",(customer_id,)).fetchall(); con.close()
    all_rows=[dict(x) for x in entries]
    opening=sum((1 if x["entry_type"]=="charge" else -1)*int(x["amount"]) for x in all_rows if from_date and x["entry_date"]<from_date)
    rows=[x for x in all_rows if (not from_date or x["entry_date"]>=from_date) and (not to_date or x["entry_date"]<=to_date)]
    wb=Workbook(); ws=wb.active; ws.title="گردش حساب"; ws.sheet_view.rightToLeft=True
    ws.append(["صورت‌حساب مشتری"]); ws.append(["نام مشتری",customer["name"],"تلفن",customer["phone"] or ""])
    ws.append(["از تاریخ",gregorian_to_jalali(from_date) if from_date else "ابتدای سوابق","تا تاریخ",gregorian_to_jalali(to_date) if to_date else "انتهای سوابق"])
    ws.append(["مانده اول دوره",opening,"واحد", "ریال"]); ws.append([])
    ws.append(["ردیف","تاریخ","بدهکار","بستانکار","مانده تجمعی","روش دریافت","شناسه چک","شرح","ثبت‌کننده"])
    bal=opening; charges=payments=0
    methods={"cash":"نقدی","card_transfer":"کارت‌به‌کارت","bank_transfer":"انتقال بانکی","check":"چک دریافتی"}
    for i,e in enumerate(rows,1):
        debit=int(e["amount"]) if e["entry_type"]=="charge" else 0
        credit=int(e["amount"]) if e["entry_type"]=="payment" else 0
        charges+=debit; payments+=credit; bal+=debit-credit
        ws.append([i,gregorian_to_jalali(e["entry_date"]),debit,credit,bal,"فروش/بدهی" if debit else methods.get(e["payment_method"],""),e.get("sayad_id") or "",e.get("description") or "",e.get("display_name") or e.get("created_by") or ""])
    ws.append([]); ws.append(["جمع بدهکار",charges,"جمع بستانکار",payments,"مانده پایان دوره",bal])
    for cell in ws[1]: cell.font=Font(bold=True,color="FFFFFF",size=14); cell.fill=PatternFill("solid",fgColor="17394A")
    for cell in ws[6]: cell.font=Font(bold=True,color="FFFFFF"); cell.fill=PatternFill("solid",fgColor="176B87")
    for row in ws.iter_rows():
        for cell in row: cell.alignment=Alignment(horizontal="right",vertical="center")
    for i,w in enumerate([8,16,18,18,20,18,22,38,20],1): ws.column_dimensions[get_column_letter(i)].width=w
    ws.freeze_panes="A7"; ws.auto_filter.ref=f"A6:I{6+len(rows)}"
    out=io.BytesIO(); wb.save(out); out.seek(0)
    return StreamingResponse(out,media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",headers={"Content-Disposition":"attachment; filename=customer_statement.xlsx"})

@app.post("/api/accounts/entries")
def create_account_entry(data: AccountEntryIn, user=Depends(current_user)):
    require_permission(user, "accounts.create")
    if user["role"] not in ("manager", "accounting"):
        raise HTTPException(403, "ثبت گردش حساب فقط برای مدیر و حسابداری مجاز است")
    if data.entry_type not in ("charge","payment"):
        raise HTTPException(400,"نوع گردش حساب نامعتبر است")
    entry_date=data.entry_date.strip() or date.today().isoformat()
    try: date.fromisoformat(entry_date)
    except ValueError: raise HTTPException(400,"تاریخ گردش حساب نامعتبر است")
    method=data.payment_method.strip()
    if data.entry_type=="charge":
        if data.check_id or method:
            raise HTTPException(400,"برای ثبت بدهی، روش پرداخت یا چک انتخاب نکنید")
    else:
        if method not in ("cash","bank_transfer","card_transfer","check"):
            raise HTTPException(400,"روش تسویه را انتخاب کنید")
        if (method=="check") != bool(data.check_id):
            raise HTTPException(400,"برای تسویه با چک، یک چک دریافتی انتخاب کنید")
    con=db()
    try:
        con.execute("BEGIN IMMEDIATE")
        customer=con.execute("SELECT * FROM customers WHERE id=?",(data.customer_id,)).fetchone()
        if not customer: raise HTTPException(404,"مشتری پیدا نشد")
        if data.check_id:
            chk=con.execute("SELECT * FROM checks WHERE id=?",(data.check_id,)).fetchone()
            if not chk: raise HTTPException(404,"چک انتخاب‌شده پیدا نشد")
            if chk["direction"]!="incoming" or chk["check_type"]!="normal" or chk["status"] in ("replaced","returned","cancelled") or chk["replaced_by_id"]:
                raise HTTPException(400,"فقط چک دریافتی عادی و تعیین‌تکلیف‌نشده قابل اتصال به تسویه است")
            if chk["party_name"].strip()!=customer["name"].strip():
                raise HTTPException(400,"چک انتخاب‌شده متعلق به این مشتری نیست")
            if chk["amount"]!=data.amount:
                raise HTTPException(400,"مبلغ تسویه باید با مبلغ چک انتخاب‌شده برابر باشد")
        now=datetime.utcnow().isoformat(timespec="seconds")
        cur=con.execute("""INSERT INTO account_entries(customer_id,entry_type,amount,payment_method,check_id,description,entry_date,created_by,created_at,settlement_for_check_id)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",(data.customer_id,data.entry_type,data.amount,method,data.check_id,data.description.strip(),entry_date,user["username"],now,data.check_id if data.entry_type=="payment" and data.check_id else None))
        eid=cur.lastrowid
        log_event(con,user,"ثبت گردش حساب مشتری","account_entry",eid,{"مشتری":customer["name"],"نوع":data.entry_type,"مبلغ":data.amount,"روش":method,"شناسه چک":data.check_id})
        con.commit()
    except HTTPException:
        con.rollback(); con.close(); raise
    except sqlite3.IntegrityError:
        con.rollback(); con.close(); raise HTTPException(409,"این چک قبلاً به‌عنوان تسویه در گردش حساب ثبت شده است")
    con.close(); return {"id":eid,"message":"گردش حساب ثبت شد"}


def _report_scope(user, from_date: str = "", to_date: str = "", payment_status: str = "all"):
    """ساخت شرط گزارش بر اساس بازه تاریخ سررسید و سطح دسترسی."""
    for value, label in ((from_date, "از تاریخ"), (to_date, "تا تاریخ")):
        if value:
            try:
                date.fromisoformat(value)
            except ValueError:
                raise HTTPException(400, f"{label} نامعتبر است؛ تاریخ باید میلادی ISO باشد")
    if from_date and to_date and from_date > to_date:
        raise HTTPException(400, "تاریخ شروع نباید بعد از تاریخ پایان باشد")
    clauses=["check_type='normal'", "status<>'replaced'"]; args=[]
    if from_date:
        clauses.append("due_date >= ?"); args.append(from_date)
    if to_date:
        clauses.append("due_date <= ?"); args.append(to_date)
    if payment_status not in ("all", "paid", "unpaid"):
        raise HTTPException(400, "فیلتر وضعیت وصول نامعتبر است")
    if payment_status == "paid":
        clauses.append("status = 'paid'")
    elif payment_status == "unpaid":
        clauses.append("status <> 'paid'")
    if user["role"] == "operator":
        clauses.append("created_by = ?"); args.append(user["username"])
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), tuple(args)


def _report_checks(con, where, args):
    return con.execute("""SELECT id,direction,sayad_id,check_serial,amount,due_date,received_date,bank,party_name,
        issuer_name,issuer_phone,customer_phone,recipient_user,description,status,created_by,created_at,check_type,replaces_check_id,replaced_by_id
        FROM checks""" + where + " ORDER BY due_date,id", args).fetchall()


@app.get("/api/reports")
def reports(from_date: str = "", to_date: str = "", payment_status: str = "all", user=Depends(current_user)):
    require_permission(user, "reports.view")
    """گزارش تجمیعی در بازه سررسید؛ اپراتور فقط چک‌های خودش را می‌بیند."""
    if user["role"] == "operator":
        raise HTTPException(403, "دسترسی به گزارش‌های مالی برای اپراتور باسکول مجاز نیست")
    con = db()
    where, args = _report_scope(user, from_date, to_date, payment_status)
    totals = con.execute(
        "SELECT direction, COUNT(*) AS count, COALESCE(SUM(amount),0) AS amount FROM checks" + where + " GROUP BY direction", args).fetchall()
    statuses = con.execute(
        "SELECT status, COUNT(*) AS count, COALESCE(SUM(amount),0) AS amount FROM checks" + where + " GROUP BY status ORDER BY count DESC", args).fetchall()
    customers = con.execute(
        "SELECT party_name, COUNT(*) AS count, "
        "COALESCE(SUM(CASE WHEN direction='incoming' THEN amount ELSE 0 END),0) AS incoming_amount, "
        "COALESCE(SUM(CASE WHEN direction='outgoing' THEN amount ELSE 0 END),0) AS outgoing_amount, "
        "SUM(CASE WHEN status='returned' THEN 1 ELSE 0 END) AS returned_count "
        "FROM checks" + where + " GROUP BY party_name ORDER BY (incoming_amount+outgoing_amount) DESC LIMIT 20", args).fetchall()
    overdue_sql = "SELECT COUNT(*) AS n FROM checks" + (where + " AND " if where else " WHERE ") + "due_date < ? AND status NOT IN ('paid','returned','cancelled')"
    overdue_args = args + (date.today().isoformat(),)
    overdue = con.execute(overdue_sql, overdue_args).fetchone()["n"]
    count_row = con.execute("SELECT COUNT(*) AS count, "
        "COALESCE(SUM(CASE WHEN direction='incoming' THEN amount ELSE 0 END),0) AS incoming_amount, "
        "COALESCE(SUM(CASE WHEN direction='outgoing' THEN amount ELSE 0 END),0) AS outgoing_amount, "
        "SUM(CASE WHEN status='returned' THEN 1 ELSE 0 END) AS returned_count FROM checks" + where, args).fetchone()
    con.close()
    overall=dict(count_row); overall["overdue_count"]=overdue
    return {"totals":[dict(x) for x in totals], "statuses":[dict(x) for x in statuses],
            "customers":[dict(x) for x in customers], "overall":overall,
            "from_date":from_date, "to_date":to_date, "payment_status":payment_status}


@app.get("/api/reports/rows")
def report_rows(from_date: str = "", to_date: str = "", payment_status: str = "all", user=Depends(current_user)):
    require_permission(user, "reports.view")
    """ردیف‌های جزئی گزارش برای چاپ؛ با همان محدودیت نقش کاربر."""
    if user["role"] == "operator":
        raise HTTPException(403, "دسترسی به گزارش‌های مالی برای اپراتور باسکول مجاز نیست")
    con=db(); where,args=_report_scope(user,from_date,to_date,payment_status)
    rows=_report_checks(con,where,args); con.close()
    return [dict(r) for r in rows]


@app.get("/api/reports/export.xlsx")
def export_report_xlsx(from_date: str = "", to_date: str = "", payment_status: str = "all", user=Depends(current_user)):
    require_permission(user, "reports.export")
    """خروجی اکسل گزارش چک‌ها با رعایت فیلتر تاریخ و سطح دسترسی."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill, Alignment
        from openpyxl.utils import get_column_letter
    except ImportError:
        raise HTTPException(500, "کتابخانه خروجی اکسل نصب نیست؛ وابستگی‌ها را نصب کنید")
    con=db(); where,args=_report_scope(user,from_date,to_date,payment_status)
    rows=_report_checks(con,where,args); con.close()
    wb=Workbook(); ws=wb.active; ws.title="گزارش چک‌ها"; ws.sheet_view.rightToLeft=True
    ws.append(["گزارش خزانه چک معدن"])
    ws.append(["بازه سررسید", gregorian_to_jalali(from_date) if from_date else "ابتدای سوابق", gregorian_to_jalali(to_date) if to_date else "انتهای سوابق"])
    ws.append(["تعداد چک", len(rows), "مجموع مبلغ (ریال)", sum(int(r["amount"]) for r in rows)])
    ws.append([])
    headers=["ردیف","نوع چک","شناسه صیادی","شماره سریال چک","مبلغ (ریال)","تاریخ سررسید","تاریخ دریافت چک","بانک","طرف معامله / تحویل‌دهنده","صادرکننده چک","موبایل صادرکننده","موبایل تحویل‌دهنده","دریافت‌کننده","وضعیت","ثبت‌کننده","توضیحات"]
    ws.append(headers)
    direction_fa={"incoming":"دریافتی","outgoing":"پرداختی"}
    status_fa={"registered":"ثبت‌شده","held":"نزد صندوق","endorsed":"منتقل‌شده","deposited":"واگذار به بانک","paid":"وصول/پرداخت‌شده","returned":"برگشتی","cancelled":"ابطال‌شده"}
    for i,r in enumerate(rows,1):
        ws.append([i,direction_fa.get(r["direction"],r["direction"]),r["sayad_id"],r["check_serial"],int(r["amount"]),gregorian_to_jalali(r["due_date"]),gregorian_to_jalali(r["received_date"]) if r["received_date"] else "",r["bank"],r["party_name"],r["issuer_name"],r["issuer_phone"],r["customer_phone"],r["recipient_user"],status_fa.get(r["status"],r["status"]),r["created_by"],r["description"]])
    for cell in ws[1]: cell.font=Font(name="Arial",bold=True,size=14,color="FFFFFF"); cell.fill=PatternFill("solid",fgColor="17394A")
    for cell in ws[5]: cell.font=Font(bold=True,color="FFFFFF"); cell.fill=PatternFill("solid",fgColor="176B87"); cell.alignment=Alignment(horizontal="center")
    for row in ws.iter_rows(min_row=1):
        for cell in row: cell.alignment=Alignment(horizontal="right",vertical="center")
    widths=[8,15,22,20,20,16,16,20,24,22,18,18,20,20,18,40]
    for idx,width in enumerate(widths,1): ws.column_dimensions[get_column_letter(idx)].width=width
    ws.freeze_panes="A6"; ws.auto_filter.ref=f"A5:P{ws.max_row}"
    out=io.BytesIO(); wb.save(out); out.seek(0)
    filename="khazaneh_checks_report.xlsx"
    return StreamingResponse(out,media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition":f'attachment; filename="{filename}"'})

