param(
    [string]$InstallPath = "D:\KhazaneChakMadan",
    [string]$DatabasePath = ""
)

$ErrorActionPreference = "Stop"
$SourcePath = $PSScriptRoot
$InstalledApp = Join-Path $InstallPath "app.py"
$InstalledUi = Join-Path $InstallPath "static\index.html"
$NewApp = Join-Path $SourcePath "app.py"
$NewUi = Join-Path $SourcePath "static\index.html"

if (!(Test-Path $InstalledApp) -or !(Test-Path $InstalledUi)) {
    throw "فایل‌های برنامه نصب‌شده پیدا نشدند؛ هیچ فایلی تغییر نکرد."
}
if (!(Test-Path $NewApp) -or !(Test-Path $NewUi)) {
    throw "در پوشه ZIP فایل app.py یا static\index.html پیدا نشد."
}

$AppSame = (Get-FileHash -LiteralPath $InstalledApp -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $NewApp -Algorithm SHA256).Hash
$UiSame = (Get-FileHash -LiteralPath $InstalledUi -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $NewUi -Algorithm SHA256).Hash

if ($AppSame -and $UiSame) {
    Write-Host "فایل‌های برنامه نصب‌شده با فایل‌های ZIP یکسان هستند؛ جایگزینی لازم نیست."
    Write-Host "اگر برنامه هنوز تغییرات را نشان نمی‌دهد، سرویس خزانه را کاملاً متوقف و دوباره اجرا کنید."
    exit 0
}

$Python = Join-Path $InstallPath ".venv\Scripts\python.exe"
if (!(Test-Path $Python)) {
    $PythonCommand = Get-Command python -ErrorAction SilentlyContinue
    if (!$PythonCommand) { throw "Python پیدا نشد؛ قبل از تغییر فایل‌ها عملیات متوقف شد." }
    $Python = $PythonCommand.Source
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
    for line in (root / ".env").read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if line.startswith("DATABASE_PATH="):
            db_value = line.split("=", 1)[1].strip().strip('"').strip("'")
            break
db_value = db_value or "data/khezaneh.db"
db_path = Path(db_value)
if not db_path.is_absolute():
    db_path = root / db_path
if not db_path.is_file():
    raise SystemExit("فایل دیتابیس عملیاتی پیدا نشد؛ هیچ فایل برنامه‌ای جایگزین نشد.")
backup_path = Path(os.environ["KH_BACKUP_PATH"])
backup_path.parent.mkdir(parents=True, exist_ok=True)
source = sqlite3.connect(str(db_path), timeout=30)
target = sqlite3.connect(str(backup_path))
try:
    source.backup(target)
finally:
    target.close()
    source.close()
print(str(backup_path))
'@

$BackupCode | & $Python -
if ($LASTEXITCODE -ne 0 -or !(Test-Path $BackupPath)) {
    throw "تهیه نسخه پشتیبان دیتابیس ناموفق بود؛ فایل‌های برنامه جایگزین نشدند."
}

$TempApp = "$InstalledApp.update.tmp"
$TempUi = "$InstalledUi.update.tmp"
Copy-Item -LiteralPath $NewApp -Destination $TempApp -Force
Copy-Item -LiteralPath $NewUi -Destination $TempUi -Force
Move-Item -LiteralPath $TempApp -Destination $InstalledApp -Force
Move-Item -LiteralPath $TempUi -Destination $InstalledUi -Force

Write-Host "فایل‌های برنامه به‌روزرسانی شدند."
Write-Host "نسخه پشتیبان دیتابیس: $BackupPath"
Write-Host "پوشه data، دیتابیس، تصاویر چک، .env و کلید نشست جایگزین یا حذف نشدند."
Write-Host "اکنون سرویس خزانه را کاملاً متوقف و دوباره راه‌اندازی کنید.";
