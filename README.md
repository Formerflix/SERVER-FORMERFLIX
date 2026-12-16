# FORMERFLIX v2

Servidor multimedia privado de películas y series con **FastAPI**, **SQLite / MariaDB**, **FFmpeg** y una interfaz web moderna sin selector confuso de perfiles.

## Roles y flujo de uso
- **Administrador único (`role = 'admin'`)**: Se inicializa automáticamente con `ADMIN_PASSWORD`. Es quien accede al **Panel Admin**, sube películas y episodios de series, gestiona metadatos/TMDb y administra cuentas.
- **Usuarios (`role = 'user'`)**: Cualquier cuenta creada desde el formulario de registro recibe automáticamente `role = 'user'`. Solo puede explorar el catálogo, buscar, guardar progreso/lista y reproducir contenido.

## Arranque rápido en Linux
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
SECRET_KEY="$(openssl rand -hex 32)" ADMIN_PASSWORD="TuClaveAdminSegura123" uvicorn app:app --host 0.0.0.0 --port 8000
```
