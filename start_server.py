import os, sys, logging
from pathlib import Path
ROOT = Path(__file__).resolve().parent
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
