$ErrorActionPreference = "Stop"
$Root = "D:\KhazaneChakMadan"
$Runner = Join-Path $Root "start_server.py"
$TaskName = "KhazaneChakMadan-Autostart"
try {
    if (!(Test-Path (Join-Path $Root ".venv\Scripts\pythonw.exe"))) { throw "pythonw.exe پیدا نشد." }
    if (!(Test-Path (Join-Path $Root "app.py"))) { throw "app.py پیدا نشد." }
    $Code = @'
import os, sys, logging
from pathlib import Path
ROOT = Path(r"D:\KhazaneChakMadan")
LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(exist_ok=True)
logging.basicConfig(filename=LOG_DIR / "server_autostart.log", level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s", encoding="utf-8")
os.chdir(ROOT)
sys.path.insert(0, str(ROOT))
try:
    import uvicorn
    logging.info("Starting server at 0.0.0.0:8088")
    uvicorn.run("app:app", host="0.0.0.0", port=8088, log_level="info", log_config=None)
except Exception:
    logging.exception("Server startup failed")
'@
    Set-Content -LiteralPath $Runner -Value $Code -Encoding UTF8
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 8
    Write-Host "فایل راه‌انداز اصلاح شد و وظیفه دوباره اجرا شد." -ForegroundColor Green
    Write-Host "اکنون آدرس http://192.168.1.166:8088 را آزمایش کنید."
    Write-Host "گزارش: $Root\logs\server_autostart.log"
} catch { Write-Host "خطا: $($_.Exception.Message)" -ForegroundColor Red }
Read-Host "برای بستن پنجره Enter را بزنید"
