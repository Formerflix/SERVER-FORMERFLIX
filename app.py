import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import shutil
import sqlite3
import subprocess
from pathlib import Path
from typing import Optional

import httpx
import pymysql
from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", BASE_DIR / "data"))
MEDIA_DIR = Path(os.getenv("MEDIA_DIR", "/srv/media"))
AVATAR_DIR = DATA_DIR / "avatars"
CHUNKS_DIR = DATA_DIR / "chunks"
DB_PATH = DATA_DIR / "stream.db"

DB_ENGINE = os.getenv("DB_ENGINE", "sqlite").strip().lower()
DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_NAME = os.getenv("DB_NAME", "formerflix")
DB_USER = os.getenv("DB_USER", "formerflix_user")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")

SECRET_KEY = os.getenv("SECRET_KEY", "")
TMDB_API_KEY = os.getenv("TMDB_API_KEY", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

VIDEO_EXTS = {".mp4", ".mkv", ".webm", ".mov", ".avi"}
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp"}

DATA_DIR.mkdir(parents=True, exist_ok=True)
AVATAR_DIR.mkdir(parents=True, exist_ok=True)
CHUNKS_DIR.mkdir(parents=True, exist_ok=True)
(MEDIA_DIR / "peliculas").mkdir(parents=True, exist_ok=True)
(MEDIA_DIR / "series").mkdir(parents=True, exist_ok=True)

app = FastAPI(title="FORMERFLIX")
app.mount("/avatars", StaticFiles(directory=str(AVATAR_DIR)), name="avatars")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


class DatabaseAdapter:
    """Capa unificada compatible con SQLite y MariaDB/MySQL."""

    def __init__(self):
        self.is_mariadb = DB_ENGINE in {"mariadb", "mysql"}
        if self.is_mariadb:
            self.conn = pymysql.connect(
                host=DB_HOST,
                port=DB_PORT,
                user=DB_USER,
                password=DB_PASSWORD,
                database=DB_NAME,
                charset="utf8mb4",
                cursorclass=pymysql.cursors.DictCursor,
                autocommit=False,
            )
        else:
            self.conn = sqlite3.connect(DB_PATH)
            self.conn.row_factory = sqlite3.Row

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if exc_type:
            self.conn.rollback()
        else:
            self.conn.commit()
        self.conn.close()

    def _adapt_sql(self, sql: str) -> str:
        if self.is_mariadb:
            return sql.replace("?", "%s")
        return sql

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[dict]:
        q = self._adapt_sql(sql)
        cur = self.conn.cursor()
        cur.execute(q, params)
        row = cur.fetchone()
        cur.close()
        return dict(row) if row else None

    def fetchall(self, sql: str, params: tuple = ()) -> list[dict]:
        q = self._adapt_sql(sql)
        cur = self.conn.cursor()
        cur.execute(q, params)
        rows = cur.fetchall()
        cur.close()
        return [dict(r) for r in rows]

    def execute(self, sql: str, params: tuple = ()) -> int:
        q = self._adapt_sql(sql)
        cur = self.conn.cursor()
        cur.execute(q, params)
        last_id = getattr(cur, "lastrowid", 0) or 0
        cur.close()
        return int(last_id)


def get_db() -> DatabaseAdapter:
    return DatabaseAdapter()


def hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt, expected = stored_hash.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 120_000)
    return hmac.compare_digest(dk.hex(), expected)


def sign_token(user_id: int) -> str:
    sig = hmac.new(SECRET_KEY.encode(), str(user_id).encode(), hashlib.sha256).hexdigest()
    return f"{user_id}.{sig}"


def verify_token(token: Optional[str]) -> Optional[int]:
    if not token or "." not in token:
        return None
    uid_str, sig = token.split(".", 1)
    expected = hmac.new(SECRET_KEY.encode(), uid_str.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        return int(uid_str)
    except ValueError:
        return None


def probe_media_tracks(file_path: Path) -> dict:
    default_info = {
        "width": 0,
        "height": 0,
        "audio_tracks": [
            {"index": 0, "stream_index": 0, "language": "und", "title": "Pista principal", "codec": "auto"}
        ],
    }
    if not shutil.which("ffprobe"):
        return default_info

    try:
        cmd = [
            "ffprobe",
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_streams",
            str(file_path),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        if res.returncode != 0:
            return default_info
        data = json.loads(res.stdout or "{}")
        streams = data.get("streams", [])

        width = 0
        height = 0
        for s in streams:
            if s.get("codec_type") == "video":
                width = int(s.get("width") or 0)
                height = int(s.get("height") or 0)
                break

        audio_tracks = []
        audio_pos = 0
        for s in streams:
            if s.get("codec_type") == "audio":
                tags = s.get("tags") or {}
                lang = (tags.get("language") or tags.get("LANGUAGE") or "und").lower()
                title = tags.get("title") or tags.get("handler_name") or f"Audio {audio_pos + 1} ({lang.upper()})"
                codec = s.get("codec_name") or "audio"
                audio_tracks.append({
                    "index": audio_pos,
                    "stream_index": int(s.get("index", audio_pos)),
                    "language": lang,
                    "title": title,
                    "codec": codec,
                })
                audio_pos += 1

        if not audio_tracks:
            audio_tracks = default_info["audio_tracks"]

        return {"width": width, "height": height, "audio_tracks": audio_tracks}
    except Exception:
        return default_info


def init_db():
    with get_db() as db:
        if db.is_mariadb:
            db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                username VARCHAR(120) UNIQUE NOT NULL,
                email VARCHAR(190) UNIQUE NOT NULL,
                password_hash VARCHAR(255) NOT NULL,
                role VARCHAR(32) NOT NULL DEFAULT 'user',
                avatar_url VARCHAR(255) DEFAULT '',
                active TINYINT(1) NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            db.execute("""
            CREATE TABLE IF NOT EXISTS media_items (
                id INT AUTO_INCREMENT PRIMARY KEY,
                title VARCHAR(255) NOT NULL,
                media_type VARCHAR(20) NOT NULL DEFAULT 'movie',
                series_name VARCHAR(255) DEFAULT '',
                season_num INT DEFAULT 1,
                episode_num INT DEFAULT 1,
                overview TEXT,
                release_year VARCHAR(16) DEFAULT '',
                genres VARCHAR(255) DEFAULT '',
                rating VARCHAR(16) DEFAULT '',
                poster_url VARCHAR(500) DEFAULT '',
                backdrop_url VARCHAR(500) DEFAULT '',
                file_rel_path VARCHAR(500) NOT NULL,
                audio_tracks_json TEXT,
                height INT DEFAULT 0,
                size_mb DOUBLE DEFAULT 0,
                views INT DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            db.execute("""
            CREATE TABLE IF NOT EXISTS user_progress (
                user_id INT NOT NULL,
                media_id INT NOT NULL,
                position_sec DOUBLE DEFAULT 0,
                duration_sec DOUBLE DEFAULT 0,
                in_watchlist TINYINT(1) DEFAULT 0,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id, media_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            db.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                setting_key VARCHAR(120) PRIMARY KEY,
                setting_value TEXT NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
        else:
            db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                avatar_url TEXT DEFAULT '',
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            """)
            db.execute("""
            CREATE TABLE IF NOT EXISTS media_items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                media_type TEXT NOT NULL DEFAULT 'movie',
                series_name TEXT DEFAULT '',
                season_num INTEGER DEFAULT 1,
                episode_num INTEGER DEFAULT 1,
                overview TEXT DEFAULT '',
                release_year TEXT DEFAULT '',
                genres TEXT DEFAULT '',
                rating TEXT DEFAULT '',
                poster_url TEXT DEFAULT '',
                backdrop_url TEXT DEFAULT '',
                file_rel_path TEXT NOT NULL,
                audio_tracks_json TEXT DEFAULT '[]',
                height INTEGER DEFAULT 0,
                size_mb REAL DEFAULT 0,
                views INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            """)
            db.execute("""
            CREATE TABLE IF NOT EXISTS user_progress (
                user_id INTEGER NOT NULL,
                media_id INTEGER NOT NULL,
                position_sec REAL DEFAULT 0,
                duration_sec REAL DEFAULT 0,
                in_watchlist INTEGER DEFAULT 0,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (user_id, media_id)
            );
            """)
            db.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL
            );
            """)

        admin = db.fetchone("SELECT id FROM users WHERE role = 'admin' LIMIT 1")
        if not admin:
            if not ADMIN_PASSWORD:
                raise RuntimeError("Set ADMIN_PASSWORD before initializing the first administrator.")
            db.execute(
                "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, 'admin')",
                ("Administrador", "admin@formerflix.local", hash_password(ADMIN_PASSWORD)),
            )

        if TMDB_API_KEY:
            existing_k = db.fetchone("SELECT setting_key FROM settings WHERE setting_key = 'tmdb_api_key'")
            if not existing_k:
                db.execute(
                    "INSERT INTO settings (setting_key, setting_value) VALUES ('tmdb_api_key', ?)",
                    (TMDB_API_KEY,),
                )


@app.on_event("startup")
def on_startup():
    if not SECRET_KEY:
        raise RuntimeError("Set a unique SECRET_KEY before starting the application.")
    init_db()


def get_tmdb_key(db: DatabaseAdapter) -> str:
    row = db.fetchone("SELECT setting_value FROM settings WHERE setting_key = 'tmdb_api_key'")
    return (row["setting_value"] if row else "") or TMDB_API_KEY


def get_current_user(request: Request) -> Optional[dict]:
    uid = verify_token(request.cookies.get("formerflix_session"))
    if not uid:
        return None
    with get_db() as db:
        row = db.fetchone(
            "SELECT id, username, email, role, avatar_url, active FROM users WHERE id = ?",
            (uid,),
        )
        if not row or not row["active"]:
            return None
        return row


def require_user(request: Request) -> dict:
    user = get_current_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Inicia sesión primero")
    return user


def require_admin(request: Request) -> dict:
    user = require_user(request)
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Acceso denegado: solo el administrador")
    return user


class AuthPayload(BaseModel):
    identifier: str
    password: str


class RegisterPayload(BaseModel):
    username: str
    email: str
    password: str


class TmdbKeyPayload(BaseModel):
    api_key: str


class ProgressPayload(BaseModel):
    media_id: int
    position_sec: float = 0
    duration_sec: float = 0
    toggle_watchlist: Optional[bool] = None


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


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.post("/api/auth/login")
def login(payload: AuthPayload, response: Response):
    with get_db() as db:
        user = db.fetchone(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)",
            (payload.identifier.strip(), payload.identifier.strip()),
        )
        if not user or not verify_password(payload.password, user["password_hash"]):
            raise HTTPException(status_code=401, detail="Credenciales incorrectas")
        if not user["active"]:
            raise HTTPException(status_code=403, detail="Cuenta desactivada por el administrador")

        response.set_cookie(
            key="formerflix_session",
            value=sign_token(user["id"]),
            httponly=True,
            samesite="lax",
            max_age=60 * 60 * 24 * 30,
        )
        return {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
            "role": user["role"],
            "avatar_url": user["avatar_url"],
        }


@app.post("/api/auth/register")
def register(payload: RegisterPayload, response: Response):
    if len(payload.password) < 4:
        raise HTTPException(status_code=400, detail="La contraseña debe tener al menos 4 caracteres")
    with get_db() as db:
        exists = db.fetchone(
            "SELECT id FROM users WHERE LOWER(email) = LOWER(?) OR LOWER(username) = LOWER(?)",
            (payload.email.strip(), payload.username.strip()),
        )
        if exists:
            raise HTTPException(status_code=409, detail="El usuario o correo ya existe")

        uid = db.execute(
            "INSERT INTO users (username, email, password_hash, role) VALUES (?, ?, ?, 'user')",
            (payload.username.strip(), payload.email.strip(), hash_password(payload.password)),
        )
        response.set_cookie(
            key="formerflix_session",
            value=sign_token(uid),
            httponly=True,
            samesite="lax",
            max_age=60 * 60 * 24 * 30,
        )
        return {"id": uid, "username": payload.username.strip(), "role": "user", "avatar_url": ""}


@app.post("/api/auth/logout")
def logout(response: Response):
    response.delete_cookie("formerflix_session")
    return {"ok": True}


@app.get("/api/me")
def me(request: Request):
    user = require_user(request)
    with get_db() as db:
        users = db.fetchall(
            "SELECT id, username, role, avatar_url FROM users WHERE active = 1 ORDER BY id ASC"
        )
    return {"user": user, "profiles": users}


@app.post("/api/profile/avatar")
async def upload_avatar(request: Request, file: UploadFile = File(...)):
    user = require_user(request)
    ext = Path(file.filename or "").suffix.lower()
    if ext not in IMAGE_EXTS:
        raise HTTPException(status_code=400, detail="Usa JPG, PNG o WEBP")

    filename = f"user_{user['id']}_{secrets.token_hex(4)}{ext}"
    dest = AVATAR_DIR / filename
    content = await file.read()
    dest.write_bytes(content)
    avatar_url = f"/avatars/{filename}"

    with get_db() as db:
        db.execute("UPDATE users SET avatar_url = ? WHERE id = ?", (avatar_url, user["id"]))

    return {"avatar_url": avatar_url}


@app.get("/api/admin/dashboard")
def admin_dashboard(request: Request):
    require_admin(request)
    with get_db() as db:
        total_users = db.fetchone("SELECT COUNT(*) AS c FROM users")["c"]
        total_movies = db.fetchone("SELECT COUNT(*) AS c FROM media_items WHERE media_type = 'movie'")["c"]
        total_episodes = db.fetchone("SELECT COUNT(*) AS c FROM media_items WHERE media_type = 'tv'")["c"]
        total_views = db.fetchone("SELECT COALESCE(SUM(views), 0) AS c FROM media_items")["c"]
        users = db.fetchall(
            "SELECT id, username, email, role, avatar_url, active, created_at FROM users ORDER BY id ASC"
        )
        media = db.fetchall("SELECT * FROM media_items ORDER BY id DESC")
        has_tmdb = bool(get_tmdb_key(db))
        db_type = "MariaDB / MySQL" if db.is_mariadb else "SQLite local"

    return {
        "stats": {
            "users": total_users,
            "movies": total_movies,
            "episodes": total_episodes,
            "views": total_views,
        },
        "has_tmdb": has_tmdb,
        "db_engine": db_type,
        "ffmpeg_available": bool(shutil.which("ffmpeg") and shutil.which("ffprobe")),
        "users": users,
        "media": media,
    }


@app.post("/api/admin/tmdb-key")
def save_tmdb_key(payload: TmdbKeyPayload, request: Request):
    require_admin(request)
    with get_db() as db:
        existing = db.fetchone("SELECT setting_key FROM settings WHERE setting_key = 'tmdb_api_key'")
        if existing:
            db.execute(
                "UPDATE settings SET setting_value = ? WHERE setting_key = 'tmdb_api_key'",
                (payload.api_key.strip(),),
            )
        else:
            db.execute(
                "INSERT INTO settings (setting_key, setting_value) VALUES ('tmdb_api_key', ?)",
                (payload.api_key.strip(),),
            )
    return {"ok": True}


@app.post("/api/admin/users/{user_id}/toggle")
def toggle_user(user_id: int, request: Request):
    admin = require_admin(request)
    if admin["id"] == user_id:
        raise HTTPException(status_code=400, detail="No puedes desactivar tu propia cuenta admin")
    with get_db() as db:
        u = db.fetchone("SELECT active FROM users WHERE id = ?", (user_id,))
        if not u:
            raise HTTPException(status_code=404, detail="Usuario no encontrado")
        new_val = 0 if u["active"] else 1
        db.execute("UPDATE users SET active = ? WHERE id = ?", (new_val, user_id))
    return {"ok": True, "active": new_val}


@app.delete("/api/admin/users/{user_id}")
def delete_user(user_id: int, request: Request):
    admin = require_admin(request)
    if admin["id"] == user_id:
        raise HTTPException(status_code=400, detail="No puedes eliminar tu propia cuenta admin")
    with get_db() as db:
        db.execute("DELETE FROM user_progress WHERE user_id = ?", (user_id,))
        db.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return {"ok": True}


@app.get("/api/tmdb/search")
async def tmdb_search(q: str, media_type: str = "movie", request: Request = None):
    require_admin(request)
    with get_db() as db:
        api_key = get_tmdb_key(db)
    if not api_key:
        raise HTTPException(status_code=400, detail="Configura primero tu API Key de TMDb en el panel")

    endpoint = "tv" if media_type == "tv" else "movie"
    url = f"https://api.themoviedb.org/3/search/{endpoint}"
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.get(url, params={"api_key": api_key, "query": q, "language": "es-ES"})
        r.raise_for_status()
        data = r.json()

    results = []
    for item in data.get("results", [])[:8]:
        title = item.get("title") or item.get("name") or "Sin título"
        date = item.get("release_date") or item.get("first_air_date") or ""
        poster = f"https://image.tmdb.org/t/p/w500{item['poster_path']}" if item.get("poster_path") else ""
        backdrop = f"https://image.tmdb.org/t/p/w1280{item['backdrop_path']}" if item.get("backdrop_path") else ""
        results.append({
            "tmdb_id": item["id"],
            "title": title,
            "year": date[:4],
            "overview": item.get("overview", ""),
            "rating": round(float(item.get("vote_average") or 0), 1),
            "poster_url": poster,
            "backdrop_url": backdrop,
        })
    return results


@app.get("/api/tmdb/details/{media_type}/{tmdb_id}")
async def tmdb_details(media_type: str, tmdb_id: int, request: Request):
    require_admin(request)
    with get_db() as db:
        api_key = get_tmdb_key(db)
    if not api_key:
        raise HTTPException(status_code=400, detail="Falta API Key de TMDb")

    kind = "tv" if media_type == "tv" else "movie"
    async with httpx.AsyncClient(timeout=10) as client:
        r = await client.get(
            f"https://api.themoviedb.org/3/{kind}/{tmdb_id}",
            params={"api_key": api_key, "language": "es-ES"},
        )
        r.raise_for_status()
        d = r.json()

    genres = ", ".join(g["name"] for g in d.get("genres", [])[:3])
    date = d.get("release_date") or d.get("first_air_date") or ""
    return {
        "title": d.get("title") or d.get("name") or "",
        "year": date[:4],
        "genres": genres,
        "overview": d.get("overview") or "",
        "rating": round(float(d.get("vote_average") or 0), 1),
        "poster_url": f"https://image.tmdb.org/t/p/w500{d['poster_path']}" if d.get("poster_path") else "",
        "backdrop_url": f"https://image.tmdb.org/t/p/w1280{d['backdrop_path']}" if d.get("backdrop_path") else "",
    }


@app.post("/api/admin/upload/chunk")
async def upload_chunk(
    request: Request,
    upload_id: str = Form(...),
    chunk_index: int = Form(...),
    chunk: UploadFile = File(...),
):
    """Recibe trozos de archivos grandes (.mkv / .mp4) sin saturar RAM ni timeouts."""
    require_admin(request)
    safe_uid = "".join(c for c in upload_id if c.isalnum())
    if not safe_uid:
        raise HTTPException(status_code=400, detail="upload_id inválido")

    temp_file = CHUNKS_DIR / f"{safe_uid}.part"
    mode = "wb" if chunk_index == 0 else "ab"
    data = await chunk.read()
    with open(temp_file, mode) as out:
        out.write(data)

    return {"ok": True, "chunk_index": chunk_index, "bytes_written": len(data)}


@app.post("/api/admin/upload/complete")
def complete_chunk_upload(payload: FinalizeUploadPayload, request: Request):
    """Ensambla el vídeo subido, analiza pistas con ffprobe y publica en catálogo."""
    require_admin(request)
    safe_uid = "".join(c for c in payload.upload_id if c.isalnum())
    temp_file = CHUNKS_DIR / f"{safe_uid}.part"
    if not temp_file.is_file():
        raise HTTPException(status_code=404, detail="Archivo temporal no encontrado")

    ext = Path(payload.filename).suffix.lower()
    if ext not in VIDEO_EXTS:
        temp_file.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail="Formato de vídeo no soportado")

    safe_name = f"{secrets.token_hex(6)}_{Path(payload.filename).name}"
    if payload.media_type == "tv":
        folder_name = (payload.series_name or payload.title).strip() or "Serie"
        dest_dir = MEDIA_DIR / "series" / folder_name / f"Temporada {payload.season_num:02d}"
    else:
        dest_dir = MEDIA_DIR / "peliculas"

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_file = dest_dir / safe_name
    shutil.move(str(temp_file), str(dest_file))

    probe = probe_media_tracks(dest_file)
    rel_path = dest_file.relative_to(MEDIA_DIR).as_posix()
    size_mb = round(dest_file.stat().st_size / (1024 * 1024), 1)
    audio_json = json.dumps(probe["audio_tracks"], ensure_ascii=False)

    with get_db() as db:
        new_id = db.execute(
            """
            INSERT INTO media_items (
                title, media_type, series_name, season_num, episode_num,
                overview, release_year, genres, rating, poster_url, backdrop_url,
                file_rel_path, audio_tracks_json, height, size_mb
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload.title.strip(),
                "tv" if payload.media_type == "tv" else "movie",
                payload.series_name.strip(),
                payload.season_num,
                payload.episode_num,
                payload.overview.strip(),
                payload.release_year.strip(),
                payload.genres.strip(),
                payload.rating.strip(),
                payload.poster_url.strip(),
                payload.backdrop_url.strip(),
                rel_path,
                audio_json,
                probe["height"],
                size_mb,
            ),
        )

    return {
        "ok": True,
        "id": new_id,
        "title": payload.title,
        "audio_tracks": probe["audio_tracks"],
    }


@app.delete("/api/admin/media/{media_id}")
def delete_media(media_id: int, request: Request):
    require_admin(request)
    with get_db() as db:
        row = db.fetchone("SELECT file_rel_path FROM media_items WHERE id = ?", (media_id,))
        if row:
            f = (MEDIA_DIR / row["file_rel_path"]).resolve()
            if MEDIA_DIR.resolve() in f.parents and f.is_file():
                f.unlink()
        db.execute("DELETE FROM user_progress WHERE media_id = ?", (media_id,))
        db.execute("DELETE FROM media_items WHERE id = ?", (media_id,))
    return {"ok": True}


@app.get("/api/catalog")
def catalog(request: Request):
    user = require_user(request)
    with get_db() as db:
        items = db.fetchall("SELECT * FROM media_items ORDER BY id DESC")
        prog_rows = db.fetchall(
            "SELECT media_id, position_sec, duration_sec, in_watchlist FROM user_progress WHERE user_id = ?",
            (user["id"],),
        )

    prog_map = {r["media_id"]: r for r in prog_rows}
    result = []
    for d in items:
        p = prog_map.get(d["id"], {})
        d["position_sec"] = p.get("position_sec", 0)
        d["duration_sec"] = p.get("duration_sec", 0)
        d["in_watchlist"] = bool(p.get("in_watchlist", 0))
        try:
            d["audio_tracks"] = json.loads(d.get("audio_tracks_json") or "[]")
        except Exception:
            d["audio_tracks"] = []
        result.append(d)
    return result


@app.post("/api/progress")
def update_progress(payload: ProgressPayload, request: Request):
    user = require_user(request)
    with get_db() as db:
        existing = db.fetchone(
            "SELECT position_sec, duration_sec, in_watchlist FROM user_progress WHERE user_id = ? AND media_id = ?",
            (user["id"], payload.media_id),
        )

        watch = existing["in_watchlist"] if existing else 0
        if payload.toggle_watchlist is True:
            watch = 0 if watch else 1

        pos = payload.position_sec if payload.position_sec > 0 else (existing["position_sec"] if existing else 0)
        dur = payload.duration_sec if payload.duration_sec > 0 else (existing["duration_sec"] if existing else 0)

        if existing:
            db.execute(
                "UPDATE user_progress SET position_sec = ?, duration_sec = ?, in_watchlist = ? WHERE user_id = ? AND media_id = ?",
                (pos, dur, watch, user["id"], payload.media_id),
            )
        else:
            db.execute(
                "INSERT INTO user_progress (user_id, media_id, position_sec, duration_sec, in_watchlist) VALUES (?, ?, ?, ?, ?)",
                (user["id"], payload.media_id, pos, dur, watch),
            )
    return {"ok": True, "in_watchlist": bool(watch)}


def _stream_direct_range(target: Path, request: Request, mime_type: str):
    file_size = target.stat().st_size
    range_header = request.headers.get("range")
    start, end = 0, file_size - 1
    status_code = 200

    if range_header:
        units, _, range_val = range_header.partition("=")
        if units == "bytes" and "-" in range_val:
            s_str, e_str = range_val.split("-", 1)
            if s_str:
                start = int(s_str)
            if e_str:
                end = int(e_str)
            end = min(end, file_size - 1)
            if start > end or start >= file_size:
                raise HTTPException(status_code=416, detail="Rango no válido")
            status_code = 206

    chunk_size = end - start + 1

    def iter_file():
        with open(target, "rb") as f:
            f.seek(start)
            remaining = chunk_size
            while remaining > 0:
                data = f.read(min(65536, remaining))
                if not data:
                    break
                remaining -= len(data)
                yield data

    headers = {
        "Accept-Ranges": "bytes",
        "Content-Length": str(chunk_size),
    }
    if status_code == 206:
        headers["Content-Range"] = f"bytes {start}-{end}/{file_size}"

    return StreamingResponse(
        iter_file(),
        status_code=status_code,
        media_type=mime_type,
        headers=headers,
    )


def _stream_transcoded(target: Path, audio_idx: int, quality: str):
    """
    En calidad 'original' copia el stream de vídeo (-c:v copy) para mantener
    la calidad original y minimizar CPU, cambiando solo pista de audio/contenedor.
    """
    if not shutil.which("ffmpeg"):
        raise HTTPException(status_code=501, detail="Instala ffmpeg en Ubuntu Server")

    if quality == "original":
        video_args = ["-c:v", "copy"]
    else:
        scale_map = {"1080p": "scale=-2:1080", "720p": "scale=-2:720", "480p": "scale=-2:480"}
        vf = scale_map.get(quality, "scale=-2:720")
        video_args = ["-vf", vf, "-c:v", "libx264", "-preset", "veryfast", "-crf", "22"]

    cmd = [
        "ffmpeg",
        "-loglevel",
        "error",
        "-i",
        str(target),
        "-map",
        "0:v:0",
        "-map",
        f"0:a:{max(0, audio_idx)}?",
        *video_args,
        "-c:a",
        "aac",
        "-b:a",
        "192k",
        "-movflags",
        "frag_keyframe+empty_moov",
        "-f",
        "mp4",
        "pipe:1",
    ]

    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def iter_ffmpeg():
        try:
            while True:
                chunk = proc.stdout.read(65536) if proc.stdout else b""
                if not chunk:
                    break
                yield chunk
        finally:
            if proc.stdout:
                proc.stdout.close()
            proc.terminate()
            proc.wait(timeout=5)

    return StreamingResponse(iter_ffmpeg(), media_type="video/mp4")


@app.get("/stream/{media_id}")
def stream_media(
    media_id: int,
    request: Request,
    audio: int = 0,
    quality: str = "original",
):
    require_user(request)
    with get_db() as db:
        row = db.fetchone("SELECT file_rel_path FROM media_items WHERE id = ?", (media_id,))
        if not row:
            raise HTTPException(status_code=404, detail="Contenido no encontrado")
        db.execute("UPDATE media_items SET views = views + 1 WHERE id = ?", (media_id,))

    target = (MEDIA_DIR / row["file_rel_path"]).resolve()
    if MEDIA_DIR.resolve() not in target.parents or not target.is_file():
        raise HTTPException(status_code=404, detail="Archivo de vídeo no encontrado en disco")

    needs_ffmpeg = quality != "original" or audio > 0 or target.suffix.lower() == ".mkv"
    if needs_ffmpeg and shutil.which("ffmpeg"):
        return _stream_transcoded(target, audio_idx=audio, quality=quality)

    mime_type, _ = mimetypes.guess_type(target.name)
    mime_type = mime_type or "video/mp4"
    return _stream_direct_range(target, request, mime_type)
