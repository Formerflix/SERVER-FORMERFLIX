# FORMERFLIX (Python FastAPI + MariaDB/SQLite + FFmpeg)

Plataforma de streaming local **FORMERFLIX** para PC, portátil, móvil y Smart TV con:
- **Base de datos MariaDB o SQLite:** Usa SQLite por defecto (`data/stream.db`) o **MariaDB** cambiando `DB_ENGINE=mariadb` en las variables de entorno (crea las tablas automáticamente al arrancar).
- **Subida por trozos (*Chunked Upload*) con barra de progreso en tiempo real:** Permite subir películas y episodios `.mkv` o `.mp4` de varios gigas sin cortar la conexión ni agotar la memoria RAM.
- **Calidad original sin recodificar (`-c:v copy`):** Al cambiar de idioma/pista de audio en calidad *Original*, `ffmpeg` remuxea la pista elegida sin recomprimir el vídeo, conservando la calidad original y sin saturar la CPU de tu VM.
- **Panel de Administrador exclusivo (`admin`):** Solo los usuarios con rol `admin` acceden a la gestión de usuarios, subida de vídeos y conexión con la API de TMDb.

## Primer arranque
Al crear una base de datos nueva, la aplicación crea el administrador `admin@formerflix.local`. No hay una contraseña predeterminada: define `ADMIN_PASSWORD` antes del primer arranque. También debes configurar una `SECRET_KEY` única y persistente para firmar las sesiones. No uses valores de ejemplo ni guardes secretos reales en el repositorio.

## Instalación en Ubuntu Server (con MariaDB opcional)
```bash
sudo apt update && sudo apt install -y git python3-venv ffmpeg mariadb-server
sudo mkdir -p /srv/media/peliculas /srv/media/series
sudo chown -R $USER:$USER /srv/media

# (Opcional) Crear base de datos y usuario en MariaDB; reemplaza la contraseña de ejemplo:
sudo mysql -e "CREATE DATABASE IF NOT EXISTS formerflix CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
sudo mysql -e "CREATE USER IF NOT EXISTS 'formerflix_user'@'localhost' IDENTIFIED BY 'CAMBIA_ESTA_PASSWORD';"
sudo mysql -e "GRANT ALL PRIVILEGES ON formerflix.* TO 'formerflix_user'@'localhost'; FLUSH PRIVILEGES;"

git clone https://github.com/Formerflix/SERVER-FORMERFLIX.git
cd SERVER-FORMERFLIX
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Configura una contraseña de administrador y una clave de sesiones segura.
# Conserva SECRET_KEY en la configuración del servicio para que las sesiones sigan válidas tras reiniciar.
read -rsp "Contraseña del administrador: " ADMIN_PASSWORD; echo; export ADMIN_PASSWORD
export SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"

# Arrancar con MariaDB:
DB_ENGINE=mariadb DB_USER=formerflix_user DB_PASSWORD=CAMBIA_ESTA_PASSWORD uvicorn app:app --host 0.0.0.0 --port 8000

# O arrancar directo con SQLite:
uvicorn app:app --host 0.0.0.0 --port 8000
```
