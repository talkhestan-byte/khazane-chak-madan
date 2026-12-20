param(
    [string]$InstallPath = "D:\KhazaneChakMadan",
    [string]$DatabasePath = ""
)

$ErrorActionPreference = "Stop"
$SourcePath = $PSScriptRoot
$ExpectedAppBlob = "9c139a1ab6f09b54fb0ab3adaa1beff4dab75cc9"
$ExpectedUiBlob = "d303bafe68aebbbc90001dbf66b16aa3e6dfd7ce"

$InstalledApp = Join-Path $InstallPath "app.py"
$InstalledUi = Join-Path $InstallPath "static\index.html"
$NewApp = Join-Path $SourcePath "app.py"
$NewUi = Join-Path $SourcePath "static\index.html"

if (!(Test-Path $InstalledApp) -or !(Test-Path $InstalledUi)) {
    throw "پوشه نصب یا فایل‌های نسخه فعلی پیدا نشد؛ هیچ فایلی تغییر نکرد."
}
if (!(Test-Path $NewApp) -or !(Test-Path $NewUi)) {
    throw "فایل‌های نسخه اصلاح‌شده در پوشه اسکریپت پیدا نشد."
}

$HashCode = "import hashlib,sys; d=open(sys.argv[1],'rb').read(); print(hashlib.sha1(b'blob '+str(len(d)).encode()+bytes([0])+d).hexdigest())"
$CurrentAppBlob = (& python -c $HashCode $InstalledApp).Trim()
if ($LASTEXITCODE -ne 0) { throw "خواندن اثرانگشت app.py ناموفق بود." }
$CurrentUiBlob = (& python -c $HashCode $InstalledUi).Trim()
if ($LASTEXITCODE -ne 0) { throw "خواندن اثرانگشت رابط کاربری ناموفق بود." }

if ($CurrentAppBlob -ne $ExpectedAppBlob -or $CurrentUiBlob -ne $ExpectedUiBlob) {
    throw "نسخه نصب‌شده با نسخه مبنای بررسی‌شده یکسان نیست. برای جلوگیری از جایگزینی نسخه اشتباه، عملیات متوقف شد؛ هیچ فایلی تغییر نکرد."
}

$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$BackupPath = Join-Path $InstallPath ("backups\khezaneh-before-update-" + $Stamp + ".sqlite3")
$env:KH_INSTALL_PATH = $InstallPath
$env:KH_BACKUP_PATH = $BackupPath
$env:KH_DATABASE_PATH = $DatabasePath

$BackupCode = @'
import os, sqlite3
from pathlib import Path

root = Path(os.environ["KH_INSTALL_PATH"])
db_value = os.environ.get("KH_DATABASE_PATH", "").strip()
if not db_value and (root / ".env").exists():
    for line in (root / ".env").read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("DATABASE_PATH="):
            db_value = line.split("=", 1)[1].strip().strip('"').strip("'")
            break
db_value = db_value or "data/khezaneh.db"
db_path = Path(db_value)
if not db_path.is_absolute():
    db_path = root / db_path
if not db_path.is_file():
    raise SystemExit("فایل دیتابیس عملیاتی پیدا نشد؛ عملیات متوقف شد.")
backup_path = Path(os.environ["KH_BACKUP_PATH"])
backup_path.parent.mkdir(parents=True, exist_ok=True)
source = sqlite3.connect(str(db_path))
target = sqlite3.connect(str(backup_path))
try:
    source.backup(target)
finally:
    target.close()
    source.close()
print(str(backup_path))
'@

$BackupCode | & python -
if ($LASTEXITCODE -ne 0 -or !(Test-Path $BackupPath)) {
    throw "تهیه نسخه پشتیبان دیتابیس ناموفق بود؛ فایل‌های برنامه جایگزین نشدند."
}

Copy-Item -LiteralPath $NewApp -Destination $InstalledApp -Force
New-Item -ItemType Directory -Path (Join-Path $InstallPath "static") -Force | Out-Null
Copy-Item -LiteralPath $NewUi -Destination $InstalledUi -Force

Write-Host "به‌روزرسانی فایل‌های برنامه انجام شد."
Write-Host "نسخه پشتیبان دیتابیس: $BackupPath"
Write-Host "پوشه data، فایل .env، تصاویر چک و کلید نشست کپی، حذف یا جایگزین نشدند."
Write-Host "اکنون سرویس را راه‌اندازی مجدد و ورود و سوابق چک/حساب را بررسی کنید."
