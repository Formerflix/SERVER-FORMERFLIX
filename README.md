# FORMERFLIX v3

Servidor multimedia privado con **FastAPI**, **SQLite / MariaDB**, **FFmpeg**, interfaz a pantalla completa y reproductor personalizado.

## Arranque rápido
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
UPLOAD_TMP_DIR="/srv/media/.tmp_uploads" SECRET_KEY="$(openssl rand -hex 32)" ADMIN_PASSWORD="TuClaveAdminSegura123" uvicorn app:app --host 0.0.0.0 --port 8000
```
