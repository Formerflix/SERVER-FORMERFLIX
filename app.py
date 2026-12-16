import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Optional

import httpx
import pymysql
from fastapi import FastAPI, File, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.environ.get("DATA_DIR", BASE_DIR / "data"))
TEMPLATES_DIR = Path(os.environ.get("TEMPLATES_DIR", BASE_DIR / "templates"))
MEDIA_ROOT = Path(os.environ.get("MEDIA_ROOT", "/srv/media"))
MOVIES_DIR = MEDIA_ROOT / "peliculas"
SERIES_DIR = MEDIA_ROOT / "series"
UPLOAD_TMP_DIR = Path(os.environ.get("UPLOAD_TMP_DIR", "/srv/media/.tmp_uploads"))

SECRET_KEY = os.environ.get("SECRET_KEY", "").strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()
TMDB_API_KEY_ENV = os.environ.get("TMDB_API_KEY", "").strip()

DB_HOST = os.environ.get("DB_HOST", "").strip()
DB_PORT = int(os.environ.get("DB_PORT", "3306") or "3306")
DB_NAME = os.environ.get("DB_NAME", "").strip()
DB_USER = os.environ.get("DB_USER", "").strip()
DB_PASS = os.environ.get("DB_PASS", "").strip()

COOKIE_NAME = "formerflix_session"
CHUNK_SIZE_LIMIT = 200 * 1024 * 1024  # 200 MB por bloque

app = FastAPI(title="FORMERFLIX", version="3.0.0")


class DatabaseAdapter:
    def __init__(self):
        self.is_mariadb = bool(DB_HOST and DB_NAME and DB_USER)
        self.conn = None

    def __enter__(self):
        if self.is_mariadb:
            self.conn = pymysql.connect(
                host=DB_HOST,
                port=DB_PORT,
                user=DB_USER,
                password=DB_PASS,
                database=DB_NAME,
                charset="utf8mb4",
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=False,
            )
        else:
            DATA_DIR.mkdir(parents=True, exist_ok=True)
            db_path = DATA_DIR / "formerflix.db"
            self.conn = sqlite3.connect(str(db_path), timeout=30)
            self.conn.row_factory = sqlite3.Row
            self.conn.execute("PRAGMA foreign_keys = ON;")
            self.conn.execute("PRAGMA journal_mode = WAL;")
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.conn:
            try:
                if exc_type is None:
                    self.conn.commit()
                else:
                    self.conn.rollback()
            finally:
                self.conn.close()

    def _adapt_sql(self, sql: str) -> str:
        if self.is_mariadb:
            return sql.replace("?", "%s")
        return sql

    def _row_to_dict(self, row) -> Optional[dict]:
        if row is None:
            return None
        if isinstance(row, dict):
            return dict(row)
        return {k: row[k] for k in row.keys()}

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[dict]:
        cur = self.conn.cursor()
        try:
            cur.execute(self._adapt_sql(sql), params)
            row = cur.fetchone()
            return self._row_to_dict(row)
        finally:
            cur.close()

    def fetchall(self, sql: str, params: tuple = ()) -> list[dict]:
        cur = self.conn.cursor()
        try:
            cur.execute(self._adapt_sql(sql), params)
            rows = cur.fetchall()
            return [self._row_to_dict(r) for r in rows if r is not None]
        finally:
            cur.close()

    def execute(self, sql: str, params: tuple = ()) -> int:
        cur = self.conn.cursor()
        try:
            cur.execute(self._adapt_sql(sql), params)
            if self.is_mariadb:
                last_id = getattr(cur, "lastrowid", 0) or 0
            else:
                res = cur.execute("SELECT last_insert_rowid()").fetchone()
                last_id = res[0] if res else 0
            return int(last_id or 0)
        finally:
            cur.close()


def get_db() -> DatabaseAdapter:
    return DatabaseAdapter()


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt_hex = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_hex.encode("utf-8"), 120_000)
    return f"{salt_hex}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or "$" not in stored_hash:
        return False
    salt_hex, expected_hex = stored_hash.split("$", 1)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_hex.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def sign_token(user_id: int) -> str:
    exp = int(time.time()) + 60 * 60 * 24 * 14
    payload = f"{user_id}:{exp}"
    sig = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def verify_token(token: Optional[str]) -> Optional[int]:
    if not token:
        return None
    parts = token.split(":")
    if len(parts) != 3:
        return None
    uid_str, exp_str, sig = parts
    payload = f"{uid_str}:{exp_str}"
    expected = hmac.new(SECRET_KEY.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        uid = int(uid_str)
        exp = int(exp_str)
    except ValueError:
        return None
    if exp < int(time.time()):
        return None
    return uid


def init_db() -> None:
    MOVIES_DIR.mkdir(parents=True, exist_ok=True)
    SERIES_DIR.mkdir(parents=True, exist_ok=True)
    UPLOAD_TMP_DIR.mkdir(parents=True, exist_ok=True)

    with get_db() as db:
        if db.is_mariadb:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(120) NOT NULL UNIQUE,
                    email VARCHAR(190) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    role VARCHAR(20) NOT NULL DEFAULT 'user',
                    active TINYINT(1) NOT NULL DEFAULT 1,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS media_items (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    title VARCHAR(255) NOT NULL,
                    media_type VARCHAR(20) NOT NULL DEFAULT 'movie',
                    series_name VARCHAR(255) NOT NULL DEFAULT '',
                    season_num INT NOT NULL DEFAULT 1,
                    episode_num INT NOT NULL DEFAULT 1,
                    overview TEXT,
                    release_year VARCHAR(16) NOT NULL DEFAULT '',
                    genres VARCHAR(255) NOT NULL DEFAULT '',
                    rating VARCHAR(16) NOT NULL DEFAULT '',
                    poster_url VARCHAR(500) NOT NULL DEFAULT '',
                    backdrop_url VARCHAR(500) NOT NULL DEFAULT '',
                    file_rel_path VARCHAR(500) NOT NULL,
                    audio_tracks_json TEXT,
                    duration_sec DOUBLE NOT NULL DEFAULT 0,
                    height INT NOT NULL DEFAULT 0,
                    size_mb DOUBLE NOT NULL DEFAULT 0,
                    views INT NOT NULL DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS user_progress (
                    user_id INT NOT NULL,
                    media_id INT NOT NULL,
                    position_sec DOUBLE NOT NULL DEFAULT 0,
                    duration_sec DOUBLE NOT NULL DEFAULT 0,
                    in_watchlist TINYINT(1) NOT NULL DEFAULT 0,
                    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                    PRIMARY KEY (user_id, media_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS app_settings (
                    setting_key VARCHAR(100) PRIMARY KEY,
                    setting_value TEXT
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
                """
            )
        else:
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS media_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL,
                    media_type TEXT NOT NULL DEFAULT 'movie',
                    series_name TEXT NOT NULL DEFAULT '',
                    season_num INTEGER NOT NULL DEFAULT 1,
                    episode_num INTEGER NOT NULL DEFAULT 1,
                    overview TEXT,
                    release_year TEXT NOT NULL DEFAULT '',
                    genres TEXT NOT NULL DEFAULT '',
                    rating TEXT NOT NULL DEFAULT '',
                    poster_url TEXT NOT NULL DEFAULT '',
                    backdrop_url TEXT NOT NULL DEFAULT '',
                    file_rel_path TEXT NOT NULL,
                    audio_tracks_json TEXT,
                    duration_sec REAL NOT NULL DEFAULT 0,
                    height INTEGER NOT NULL DEFAULT 0,
                    size_mb REAL NOT NULL DEFAULT 0,
                    views INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS user_progress (
                    user_id INTEGER NOT NULL,
                    media_id INTEGER NOT NULL,
                    position_sec REAL NOT NULL DEFAULT 0,
                    duration_sec REAL NOT NULL DEFAULT 0,
                    in_watchlist INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    PRIMARY KEY (user_id, media_id)
                )
                """
            )
            db.execute(
                """
                CREATE TABLE IF NOT EXISTS app_settings (
                    setting_key TEXT PRIMARY KEY,
                    setting_value TEXT
                )
                """
            )

        # Migración suave si media_items existía sin duration_sec
        try:
            if db.is_mariadb:
                col = db.fetchone("SHOW COLUMNS FROM media_items LIKE 'duration_sec'")
                if not col:
                    db.execute("ALTER TABLE media_items ADD COLUMN duration_sec DOUBLE NOT NULL DEFAULT 0")
            else:
                cols = db.fetchall("PRAGMA table_info(media_items)")
                col_names = {c.get("name") for c in cols}
                if "duration_sec" not in col_names:
                    db.execute("ALTER TABLE media_items ADD COLUMN duration_sec REAL NOT NULL DEFAULT 0")
        except Exception:
            pass

        existing_admin = db.fetchone("SELECT id FROM users WHERE role = 'admin' LIMIT 1")
        if not existing_admin:
            if not ADMIN_PASSWORD:
                raise RuntimeError("Set ADMIN_PASSWORD before initializing the first administrator.")
            admin_user = db.fetchone("SELECT id FROM users WHERE LOWER(username) = 'admin'")
            if admin_user:
                db.execute(
                    "UPDATE users SET role = 'admin', password_hash = ?, active = 1 WHERE id = ?",
                    (hash_password(ADMIN_PASSWORD), admin_user["id"]),
                )
            else:
                db.execute(
                    "INSERT INTO users (username, email, password_hash, role, active) VALUES (?, ?, ?, 'admin', 1)",
                    ("admin", "admin@formerflix.local", hash_password(ADMIN_PASSWORD)),
                )


@app.on_event("startup")
def on_startup() -> None:
    if not SECRET_KEY or len(SECRET_KEY) < 12:
        raise RuntimeError("Set a unique SECRET_KEY before starting the application.")
    init_db()


def get_current_user(request: Request) -> Optional[dict]:
    token = request.cookies.get(COOKIE_NAME)
    uid = verify_token(token)
    if not uid:
        return None
    with get_db() as db:
        user = db.fetchone(
            "SELECT id, username, email, role, active, created_at FROM users WHERE id = ?",
            (uid,),
        )
        if not user or not int(user.get("active", 1)):
            return None
        return user


def require_user(request: Request) -> dict:
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Inicia sesión para continuar.")
    return user


def require_admin(request: Request) -> dict:
    user = require_user(request)
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Acceso restringido al administrador.")
    return user


def get_tmdb_api_key(db: DatabaseAdapter) -> str:
    if TMDB_API_KEY_ENV:
        return TMDB_API_KEY_ENV
    row = db.fetchone("SELECT setting_value FROM app_settings WHERE setting_key = 'tmdb_api_key'")
    return (row.get("setting_value") or "").strip() if row else ""


def safe_slug(text: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", text.strip())
    return cleaned.strip("_") or "media"


def resolve_media_path(file_rel_path: str) -> Optional[Path]:
    if not file_rel_path:
        return None
    candidate = (MEDIA_ROOT / file_rel_path).resolve()
    root_resolved = MEDIA_ROOT.resolve()
    if candidate == root_resolved or root_resolved not in candidate.parents:
        return None
    return candidate


def probe_media_info(file_path: Path) -> dict:
    tracks = []
    height = 0
    duration = 0.0
    try:
        cmd = [
            "ffprobe",
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            str(file_path),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        if proc.returncode == 0 and proc.stdout:
            data = json.loads(proc.stdout)
            fmt = data.get("format") or {}
            try:
                duration = float(fmt.get("duration") or 0.0)
            except Exception:
                duration = 0.0
            audio_idx = 0
            for stream in data.get("streams", []):
                ctype = stream.get("codec_type")
                if ctype == "video" and height == 0:
                    height = int(stream.get("height") or 0)
                elif ctype == "audio":
                    tags = stream.get("tags") or {}
                    lang = tags.get("language") or "und"
                    title = tags.get("title") or f"Pista {audio_idx + 1} ({lang})"
                    tracks.append({"index": audio_idx, "language": lang, "title": title})
                    audio_idx += 1
    except Exception:
        pass
    if not tracks:
        tracks = [{"index": 0, "language": "und", "title": "Audio principal"}]
    return {"height": height, "duration_sec": duration, "audio_tracks": tracks}


def remux_for_web(src_path: Path, dst_path: Path) -> Path:
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    temp_dst = dst_path.with_suffix(".remux.mp4")
    try:
        cmd = [
            "ffmpeg",
            "-y",
            "-i",
            str(src_path),
            "-map",
            "0:v:0?",
            "-map",
            "0:a?",
            "-c:v",
            "copy",
            "-c:a",
            "aac",
            "-b:a",
            "160k",
            "-movflags",
            "+faststart",
            str(temp_dst),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        if proc.returncode == 0 and temp_dst.exists() and temp_dst.stat().st_size > 0:
            if src_path != dst_path and src_path.exists():
                src_path.unlink(missing_ok=True)
            shutil.move(str(temp_dst), str(dst_path))
            return dst_path
    except Exception:
        pass
    finally:
        temp_dst.unlink(missing_ok=True)

    if src_path != dst_path:
        shutil.move(str(src_path), str(dst_path))
    return dst_path


class AuthPayload(BaseModel):
    identifier: str
    password: str


class RegisterPayload(BaseModel):
    username: str
    email: str
    password: str


class TmdbKeyPayload(BaseModel):
    api_key: str


class FinalizeUploadPayload(BaseModel):
    upload_id: str
    filename: str
    title: str
    media_type: str = "movie"
    series_name: str = ""
    season_num: int = 1
    episode_num: int = 1
    overview: str = ""
    release_year: str = ""
    genres: str = ""
    rating: str = ""
    poster_url: str = ""
    backdrop_url: str = ""


class ProgressPayload(BaseModel):
    media_id: int
    position_sec: float = 0.0
    duration_sec: float = 0.0
    in_watchlist: Optional[bool] = None


@app.get("/", response_class=HTMLResponse)
def index_page() -> HTMLResponse:
    html_path = TEMPLATES_DIR / "index.html"
    if not html_path.exists():
        return HTMLResponse("<h1>FORMERFLIX</h1><p>Falta templates/index.html</p>", status_code=500)
    return HTMLResponse(html_path.read_text(encoding="utf-8"))


@app.get("/api/health")
def health_check() -> dict:
    with get_db() as db:
        db.fetchone("SELECT 1 AS ok")
        engine = "mariadb" if db.is_mariadb else "sqlite"
    return {"status": "ok", "engine": engine}


@app.post("/api/auth/login")
def login(payload: AuthPayload, response: Response) -> dict:
    ident = payload.identifier.strip().lower()
    if not ident or not payload.password:
        raise HTTPException(status_code=400, detail="Introduce tu usuario/correo y contraseña.")
    with get_db() as db:
        user = db.fetchone(
            "SELECT id, username, email, password_hash, role, active FROM users WHERE LOWER(username) = ? OR LOWER(email) = ?",
            (ident, ident),
        )
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Credenciales incorrectas.")
        if not int(user.get("active", 1)):
            raise HTTPException(status_code=403, detail="Esta cuenta está desactivada.")

        response.set_cookie(
            key=COOKIE_NAME,
            value=sign_token(int(user["id"])),
            httponly=True,
            samesite="lax",
            max_age=60 * 60 * 24 * 14,
            path="/",
        )
        return {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
        }


@app.post("/api/auth/register")
def register(payload: RegisterPayload, response: Response) -> dict:
    username = payload.username.strip()
    email = payload.email.strip().lower()
    if len(username) < 2:
        raise HTTPException(status_code=400, detail="El nombre de usuario debe tener al menos 2 caracteres.")
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Introduce un correo electrónico válido.")
    if len(payload.password) < 6:
        raise HTTPException(status_code=400, detail="La contraseña debe tener al menos 6 caracteres.")

    with get_db() as db:
        exists = db.fetchone(
            "SELECT id FROM users WHERE LOWER(username) = LOWER(?) OR LOWER(email) = LOWER(?)",
            (username, email),
        )
        if exists:
            raise HTTPException(status_code=409, detail="Ese nombre de usuario o correo ya está registrado.")

        uid = db.execute(
            "INSERT INTO users (username, email, password_hash, role, active) VALUES (?, ?, ?, 'user', 1)",
            (username, email, hash_password(payload.password)),
        )

    response.set_cookie(
        key=COOKIE_NAME,
        value=sign_token(uid),
        httponly=True,
        samesite="lax",
        max_age=60 * 60 * 24 * 14,
        path="/",
    )
    return {
        "id": uid,
        "username": username,
        "email": email,
        "role": "user",
    }


@app.post("/api/auth/logout")
def logout(response: Response) -> dict:
    response.delete_cookie(key=COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/me")
def me(request: Request) -> dict:
    user = require_user(request)
    with get_db() as db:
        has_tmdb = bool(get_tmdb_api_key(db)) if user.get("role") == "admin" else False
    return {
        "id": user["id"],
        "username": user["username"],
        "email": user["email"],
        "role": user["role"],
        "has_tmdb_key": has_tmdb,
    }


@app.get("/api/admin/overview")
def admin_overview(request: Request) -> dict:
    require_admin(request)
    with get_db() as db:
        users = db.fetchall(
            "SELECT id, username, email, role, active, created_at FROM users ORDER BY id ASC"
        )
        items = db.fetchall(
            "SELECT id, title, media_type, series_name, season_num, episode_num, release_year, genres, size_mb, views, created_at FROM media_items ORDER BY id DESC"
        )
        tmdb_key = get_tmdb_api_key(db)
        engine = "mariadb" if db.is_mariadb else "sqlite"

    return {
        "engine": engine,
        "media_root": str(MEDIA_ROOT),
        "has_tmdb_key": bool(tmdb_key),
        "users_count": len(users),
        "media_count": len(items),
        "users": users,
        "media": items,
    }


@app.post("/api/admin/tmdb-key")
def save_tmdb_key(payload: TmdbKeyPayload, request: Request) -> dict:
    require_admin(request)
    key = payload.api_key.strip()
    with get_db() as db:
        if db.is_mariadb:
            db.execute(
                """
                INSERT INTO app_settings (setting_key, setting_value) VALUES ('tmdb_api_key', ?)
                ON DUPLICATE KEY UPDATE setting_value = VALUES(setting_value)
                """,
                (key,),
            )
        else:
            db.execute(
                """
                INSERT INTO app_settings (setting_key, setting_value) VALUES ('tmdb_api_key', ?)
                ON CONFLICT(setting_key) DO UPDATE SET setting_value = excluded.setting_value
                """,
                (key,),
            )
    return {"ok": True, "has_tmdb_key": bool(key)}


@app.post("/api/admin/users/{user_id}/toggle")
def toggle_user(user_id: int, request: Request) -> dict:
    admin = require_admin(request)
    if admin["id"] == user_id:
        raise HTTPException(status_code=400, detail="No puedes desactivar tu propia cuenta de administrador.")
    with get_db() as db:
        target = db.fetchone("SELECT id, role, active FROM users WHERE id = ?", (user_id,))
        if not target:
            raise HTTPException(status_code=404, detail="Usuario no encontrado.")
        if target.get("role") == "admin":
            raise HTTPException(status_code=400, detail="No se puede desactivar una cuenta de administrador.")
        new_active = 0 if int(target.get("active", 1)) else 1
        db.execute("UPDATE users SET active = ? WHERE id = ?", (new_active, user_id))
    return {"id": user_id, "active": bool(new_active)}


@app.delete("/api/admin/users/{user_id}")
def delete_user(user_id: int, request: Request) -> dict:
    admin = require_admin(request)
    if admin["id"] == user_id:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propia cuenta.")
    with get_db() as db:
        target = db.fetchone("SELECT id, role FROM users WHERE id = ?", (user_id,))
        if not target:
            raise HTTPException(status_code=404, detail="Usuario no encontrado.")
        if target.get("role") == "admin":
            raise HTTPException(status_code=400, detail="No se puede eliminar una cuenta de administrador.")
        db.execute("DELETE FROM user_progress WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return {"deleted": True, "id": user_id}


@app.get("/api/admin/tmdb/search")
async def tmdb_search(q: str, media_type: str = "movie", request: Request = None) -> dict:
    require_admin(request)
    query = q.strip()
    if not query:
        return {"results": []}
    with get_db() as db:
        api_key = get_tmdb_api_key(db)
    if not api_key:
        raise HTTPException(status_code=400, detail="Configura primero tu TMDB_API_KEY.")

    endpoint = "tv" if media_type == "series" else "movie"
    url = f"https://api.themoviedb.org/3/search/{endpoint}"
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(url, params={"api_key": api_key, "query": query, "language": "es-ES"})
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail="Error consultando TMDb.")
        data = resp.json()

    results = []
    for r in data.get("results", [])[:8]:
        title = r.get("title") or r.get("name") or "Sin título"
        date_str = r.get("release_date") or r.get("first_air_date") or ""
        year = date_str[:4] if len(date_str) >= 4 else ""
        poster = f"https://image.tmdb.org/t/p/w500{r['poster_path']}" if r.get("poster_path") else ""
        backdrop = f"https://image.tmdb.org/t/p/w1280{r['backdrop_path']}" if r.get("backdrop_path") else ""
        vote = r.get("vote_average")
        rating = f"{round(float(vote), 1)}/10" if isinstance(vote, (int, float)) and vote > 0 else ""
        results.append(
            {
                "tmdb_id": r.get("id"),
                "media_type": "series" if media_type == "series" else "movie",
                "title": title,
                "release_year": year,
                "overview": r.get("overview") or "",
                "rating": rating,
                "poster_url": poster,
                "backdrop_url": backdrop,
            }
        )
    return {"results": results}


@app.get("/api/admin/tmdb/details/{media_type}/{tmdb_id}")
async def tmdb_details(media_type: str, tmdb_id: int, request: Request) -> dict:
    require_admin(request)
    with get_db() as db:
        api_key = get_tmdb_api_key(db)
    if not api_key:
        raise HTTPException(status_code=400, detail="Configura primero tu TMDB_API_KEY.")

    endpoint = "tv" if media_type == "series" else "movie"
    url = f"https://api.themoviedb.org/3/{endpoint}/{tmdb_id}"
    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(url, params={"api_key": api_key, "language": "es-ES"})
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail="No se pudieron obtener los detalles de TMDb.")
        r = resp.json()

    genres_list = [g.get("name", "") for g in r.get("genres", []) if g.get("name")]
    title = r.get("title") or r.get("name") or "Sin título"
    date_str = r.get("release_date") or r.get("first_air_date") or ""
    year = date_str[:4] if len(date_str) >= 4 else ""
    poster = f"https://image.tmdb.org/t/p/w500{r['poster_path']}" if r.get("poster_path") else ""
    backdrop = f"https://image.tmdb.org/t/p/w1280{r['backdrop_path']}" if r.get("backdrop_path") else ""
    vote = r.get("vote_average")
    rating = f"{round(float(vote), 1)}/10" if isinstance(vote, (int, float)) and vote > 0 else ""

    return {
        "title": title,
        "release_year": year,
        "overview": r.get("overview") or "",
        "genres": ", ".join(genres_list[:3]),
        "rating": rating,
        "poster_url": poster,
        "backdrop_url": backdrop,
    }


@app.post("/api/admin/upload/chunk")
async def upload_chunk(
    upload_id: str,
    chunk_index: int,
    total_chunks: int,
    request: Request,
    file: UploadFile = File(...),
) -> dict:
    require_admin(request)
    clean_id = safe_slug(upload_id)
    if not clean_id or chunk_index < 0 or total_chunks <= 0 or chunk_index >= total_chunks:
        raise HTTPException(status_code=400, detail="Parámetros de subida inválidos.")

    session_dir = UPLOAD_TMP_DIR / clean_id
    session_dir.mkdir(parents=True, exist_ok=True)
    part_path = session_dir / f"part_{chunk_index:06d}"

    written = 0
    with part_path.open("wb") as out:
        while True:
            buf = await file.read(1024 * 1024)
            if not buf:
                break
            written += len(buf)
            if written > CHUNK_SIZE_LIMIT:
                part_path.unlink(missing_ok=True)
                raise HTTPException(status_code=413, detail="El bloque supera el tamaño permitido.")
            out.write(buf)

    return {"ok": True, "upload_id": clean_id, "chunk_index": chunk_index}


@app.post("/api/admin/upload/finalize")
def finalize_upload(payload: FinalizeUploadPayload, request: Request) -> dict:
    require_admin(request)
    clean_id = safe_slug(payload.upload_id)
    session_dir = UPLOAD_TMP_DIR / clean_id
    parts = sorted(session_dir.glob("part_*")) if session_dir.exists() else []
    if not parts:
        raise HTTPException(status_code=400, detail="No se encontraron bloques subidos para finalizar.")

    title = payload.title.strip()
    if not title:
        raise HTTPException(status_code=400, detail="El título es obligatorio.")

    m_type = "series" if payload.media_type == "series" else "movie"
    ext = Path(payload.filename).suffix.lower()
    if ext not in {".mp4", ".mkv", ".webm", ".mov", ".avi", ".m4v"}:
        ext = ".mp4"

    assembled_tmp = session_dir / f"assembled{ext}"
    try:
        with assembled_tmp.open("wb") as dst:
            for p in parts:
                with p.open("rb") as src:
                    shutil.copyfileobj(src, dst, length=4 * 1024 * 1024)

        if m_type == "series":
            s_name = safe_slug(payload.series_name.strip() or title)
            s_num = max(1, int(payload.season_num or 1))
            e_num = max(1, int(payload.episode_num or 1))
            rel_dir = Path("series") / s_name / f"S{s_num:02d}"
            target_file = MEDIA_ROOT / rel_dir / f"E{e_num:02d}_{safe_slug(title)}.mp4"
            final_rel = str(rel_dir / f"E{e_num:02d}_{safe_slug(title)}.mp4")
        else:
            rel_dir = Path("peliculas")
            slug_title = safe_slug(title)
            target_file = MEDIA_ROOT / rel_dir / f"{slug_title}.mp4"
            if target_file.exists():
                target_file = MEDIA_ROOT / rel_dir / f"{slug_title}_{int(time.time())}.mp4"
            final_rel = str(target_file.relative_to(MEDIA_ROOT))

        final_path = remux_for_web(assembled_tmp, target_file)
        info = probe_media_info(final_path)
        size_mb = round(final_path.stat().st_size / (1024 * 1024), 2)

        with get_db() as db:
            media_id = db.execute(
                """
                INSERT INTO media_items (
                    title, media_type, series_name, season_num, episode_num,
                    overview, release_year, genres, rating, poster_url, backdrop_url,
                    file_rel_path, audio_tracks_json, duration_sec, height, size_mb, views
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    title,
                    m_type,
                    payload.series_name.strip() if m_type == "series" else "",
                    max(1, int(payload.season_num or 1)),
                    max(1, int(payload.episode_num or 1)),
                    payload.overview.strip(),
                    payload.release_year.strip(),
                    payload.genres.strip(),
                    payload.rating.strip(),
                    payload.poster_url.strip(),
                    payload.backdrop_url.strip(),
                    final_rel,
                    json.dumps(info["audio_tracks"], ensure_ascii=False),
                    float(info["duration_sec"]),
                    int(info["height"]),
                    size_mb,
                ),
            )

        return {"ok": True, "id": media_id, "title": title, "media_type": m_type, "size_mb": size_mb}
    finally:
        shutil.rmtree(session_dir, ignore_errors=True)


@app.delete("/api/admin/media/{media_id}")
def delete_media(media_id: int, request: Request) -> dict:
    require_admin(request)
    with get_db() as db:
        item = db.fetchone("SELECT id, file_rel_path FROM media_items WHERE id = ?", (media_id,))
        if not item:
            raise HTTPException(status_code=404, detail="Contenido no encontrado.")
        file_path = resolve_media_path(item.get("file_rel_path") or "")
        if file_path and file_path.exists():
            file_path.unlink(missing_ok=True)
        db.execute("DELETE FROM user_progress WHERE media_id = ?", (media_id,))
        db.execute("DELETE FROM media_items WHERE id = ?", (media_id,))
    return {"deleted": True, "id": media_id}


@app.get("/api/catalog")
def catalog(request: Request, q: str = "", media_type: str = "") -> dict:
    user = require_user(request)
    search_q = q.strip().lower()
    m_filter = media_type.strip().lower()

    with get_db() as db:
        rows = db.fetchall("SELECT * FROM media_items ORDER BY id DESC")
        prog_rows = db.fetchall(
            "SELECT media_id, position_sec, duration_sec, in_watchlist FROM user_progress WHERE user_id = ?",
            (user["id"],),
        )

    progress_map = {int(p["media_id"]): p for p in prog_rows}
    items = []
    for r in rows:
        if m_filter in {"movie", "series"} and r.get("media_type") != m_filter:
            continue
        haystack = f"{r.get('title','')} {r.get('series_name','')} {r.get('genres','')} {r.get('overview','')}".lower()
        if search_q and search_q not in haystack:
            continue

        try:
            tracks = json.loads(r.get("audio_tracks_json") or "[]")
        except Exception:
            tracks = [{"index": 0, "language": "und", "title": "Audio principal"}]

        prog = progress_map.get(int(r["id"]), {})
        pos = float(prog.get("position_sec") or 0.0)
        dur = float(prog.get("duration_sec") or r.get("duration_sec") or 0.0)
        pct = min(100, round((pos / dur) * 100)) if dur > 0 and pos > 0 else 0

        items.append(
            {
                "id": r["id"],
                "title": r["title"],
                "media_type": r["media_type"],
                "series_name": r.get("series_name") or "",
                "season_num": int(r.get("season_num") or 1),
                "episode_num": int(r.get("episode_num") or 1),
                "overview": r.get("overview") or "",
                "release_year": r.get("release_year") or "",
                "genres": r.get("genres") or "",
                "rating": r.get("rating") or "",
                "poster_url": r.get("poster_url") or "",
                "backdrop_url": r.get("backdrop_url") or "",
                "audio_tracks": tracks,
                "duration_sec": dur,
                "height": int(r.get("height") or 0),
                "size_mb": float(r.get("size_mb") or 0.0),
                "views": int(r.get("views") or 0),
                "position_sec": pos,
                "progress_pct": pct,
                "in_watchlist": bool(prog.get("in_watchlist")),
            }
        )

    return {"items": items}


@app.post("/api/progress")
def update_progress(payload: ProgressPayload, request: Request) -> dict:
    user = require_user(request)
    pos = max(0.0, float(payload.position_sec))
    dur = max(0.0, float(payload.duration_sec))

    with get_db() as db:
        item = db.fetchone("SELECT id, duration_sec FROM media_items WHERE id = ?", (payload.media_id,))
        if not item:
            raise HTTPException(status_code=404, detail="Contenido no encontrado.")

        existing = db.fetchone(
            "SELECT position_sec, duration_sec, in_watchlist FROM user_progress WHERE user_id = ? AND media_id = ?",
            (user["id"], payload.media_id),
        )
        watchlist_val = (
            1 if payload.in_watchlist else 0
            if payload.in_watchlist is not None
            else (1 if existing and int(existing.get("in_watchlist") or 0) else 0)
        )
        final_dur = dur if dur > 0 else (float(existing.get("duration_sec") or 0.0) if existing else float(item.get("duration_sec") or 0.0))
        if dur > 0 and float(item.get("duration_sec") or 0.0) <= 0:
            db.execute("UPDATE media_items SET duration_sec = ? WHERE id = ?", (dur, payload.media_id))

        if db.is_mariadb:
            db.execute(
                """
                INSERT INTO user_progress (user_id, media_id, position_sec, duration_sec, in_watchlist)
                VALUES (?, ?, ?, ?, ?)
                ON DUPLICATE KEY UPDATE
                    position_sec = VALUES(position_sec),
                    duration_sec = VALUES(duration_sec),
                    in_watchlist = VALUES(in_watchlist)
                """,
                (user["id"], payload.media_id, pos, final_dur, watchlist_val),
            )
        else:
            db.execute(
                """
                INSERT INTO user_progress (user_id, media_id, position_sec, duration_sec, in_watchlist, updated_at)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(user_id, media_id) DO UPDATE SET
                    position_sec = excluded.position_sec,
                    duration_sec = excluded.duration_sec,
                    in_watchlist = excluded.in_watchlist,
                    updated_at = CURRENT_TIMESTAMP
                """,
                (user["id"], payload.media_id, pos, final_dur, watchlist_val),
            )

    return {"ok": True, "in_watchlist": bool(watchlist_val)}


def _iter_file_range(path: Path, start: int, end: int):
    chunk_size = 1024 * 1024
    with path.open("rb") as f:
        f.seek(start)
        remaining = end - start + 1
        while remaining > 0:
            to_read = min(chunk_size, remaining)
            data = f.read(to_read)
            if not data:
                break
            remaining -= len(data)
            yield data


def _stream_transcoded(path: Path, audio_idx: int, quality: str, start_sec: float = 0.0):
    vf_args = []
    if quality == "720p":
        vf_args = ["-vf", "scale=-2:720"]
    elif quality == "480p":
        vf_args = ["-vf", "scale=-2:480"]

    seek_args = ["-ss", f"{max(0.0, start_sec):.2f}"] if start_sec > 0.5 else []

    cmd = [
        "ffmpeg",
        "-v",
        "error",
        *seek_args,
        "-i",
        str(path),
        "-map",
        "0:v:0",
        "-map",
        f"0:a:{max(0, audio_idx)}?",
        *vf_args,
        "-c:v",
        "libx264",
        "-preset",
        "veryfast",
        "-crf",
        "23",
        "-c:a",
        "aac",
        "-b:a",
        "160k",
        "-movflags",
        "frag_keyframe+empty_moov",
        "-f",
        "mp4",
        "pipe:1",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        while True:
            buf = proc.stdout.read(256 * 1024) if proc.stdout else b""
            if not buf:
                break
            yield buf
    finally:
        if proc.stdout:
            proc.stdout.close()
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=5)


@app.get("/api/stream/{media_id}")
def stream_media(
    media_id: int,
    request: Request,
    audio: int = 0,
    quality: str = "original",
    start: float = 0.0,
):
    require_user(request)
    with get_db() as db:
        item = db.fetchone("SELECT id, file_rel_path FROM media_items WHERE id = ?", (media_id,))
        if not item:
            raise HTTPException(status_code=404, detail="Archivo multimedia no encontrado.")
        db.execute("UPDATE media_items SET views = views + 1 WHERE id = ?", (media_id,))

    file_path = resolve_media_path(item.get("file_rel_path") or "")
    if not file_path or not file_path.exists():
        raise HTTPException(status_code=404, detail="El archivo de vídeo no existe en el disco.")

    q_clean = quality.strip().lower()
    if q_clean in {"720p", "480p"} or int(audio) > 0:
        headers = {
            "Content-Type": "video/mp4",
            "Cache-Control": "no-store",
        }
        return StreamingResponse(
            _stream_transcoded(file_path, int(audio), q_clean, float(start or 0.0)),
            media_type="video/mp4",
            headers=headers,
        )

    file_size = file_path.stat().st_size
    range_header = request.headers.get("range")
    mime_type = "video/webm" if file_path.suffix.lower() == ".webm" else "video/mp4"

    if range_header:
        match = re.match(r"bytes=(\d+)-(\d*)", range_header.strip())
        if not match:
            raise HTTPException(status_code=416, detail="Rango inválido.")
        start_byte = int(match.group(1))
        end_byte = int(match.group(2)) if match.group(2) else file_size - 1
        if start_byte >= file_size or end_byte >= file_size or start_byte > end_byte:
            raise HTTPException(status_code=416, detail="Rango fuera de límites.")
        length = end_byte - start_byte + 1
        headers = {
            "Content-Range": f"bytes {start_byte}-{end_byte}/{file_size}",
            "Accept-Ranges": "bytes",
            "Content-Length": str(length),
            "Content-Type": mime_type,
        }
        return StreamingResponse(
            _iter_file_range(file_path, start_byte, end_byte),
            status_code=206,
            media_type=mime_type,
            headers=headers,
        )

    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(file_size),
        "Content-Type": mime_type,
    }
    return StreamingResponse(
        _iter_file_range(file_path, 0, file_size - 1),
        status_code=200,
        media_type=mime_type,
        headers=headers,
    )
