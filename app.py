import os
import re
import secrets
import sqlite3
import uuid
from functools import wraps

from flask import (
    Flask, abort, flash, g, redirect, render_template, request,
    send_from_directory, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

# --------------------------------------------------------------------------
# Configuración
# --------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
INSTANCE_DIR = os.path.join(BASE_DIR, "instance")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
DATABASE = os.path.join(INSTANCE_DIR, "estudiantes.db")

os.makedirs(INSTANCE_DIR, exist_ok=True)
os.makedirs(UPLOAD_DIR, exist_ok=True)


def load_secret_key():
    """Usa SECRET_KEY del entorno o genera una clave persistente en instance/."""
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    path = os.path.join(INSTANCE_DIR, "secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
    with open(path) as f:
        return f.read().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=load_secret_key(),
    MAX_CONTENT_LENGTH=5 * 1024 * 1024,  # 5 MB por solicitud
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

# Extensiones permitidas -> (tipo MIME, firmas de archivo válidas)
ALLOWED_FILES = {
    "pdf": ("application/pdf", [b"%PDF"]),
    "png": ("image/png", [b"\x89PNG\r\n\x1a\n"]),
    "jpg": ("image/jpeg", [b"\xff\xd8\xff"]),
    "jpeg": ("image/jpeg", [b"\xff\xd8\xff"]),
}
IMAGE_EXTENSIONS = {"png", "jpg", "jpeg"}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
CEDULA_RE = re.compile(r"^[0-9A-Za-z-]{5,20}$")

# --------------------------------------------------------------------------
# Base de datos
# --------------------------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name     TEXT NOT NULL,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS students (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name    TEXT NOT NULL,
    last_name     TEXT NOT NULL,
    cedula        TEXT NOT NULL UNIQUE,
    email         TEXT NOT NULL,
    career        TEXT NOT NULL,
    semester      INTEGER NOT NULL,
    file_name     TEXT,
    file_original TEXT,
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""


def init_db():
    with sqlite3.connect(DATABASE) as db:
        db.executescript(SCHEMA)


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


init_db()

# --------------------------------------------------------------------------
# Seguridad: sesión, CSRF, decoradores
# --------------------------------------------------------------------------
@app.before_request
def load_user():
    user_id = session.get("user_id")
    g.user = None
    if user_id is not None:
        g.user = get_db().execute(
            "SELECT id, full_name, email FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if g.user is None:
            session.clear()


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method == "POST":
        sent = request.form.get("_csrf", "")
        expected = session.get("_csrf", "")
        if not expected or not secrets.compare_digest(sent, expected):
            abort(400, description="Token de seguridad inválido. Recarga la página e inténtalo de nuevo.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            flash("Inicia sesión para continuar.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


# --------------------------------------------------------------------------
# Utilidades de archivos
# --------------------------------------------------------------------------
def file_extension(filename):
    return os.path.splitext(filename or "")[1].lstrip(".").lower()


def save_upload(file_storage):
    """
    Valida y guarda el archivo subido.
    Devuelve (nombre_guardado, nombre_original, error).
    Si no se subió nada devuelve (None, None, None).
    """
    if file_storage is None or not file_storage.filename:
        return None, None, None

    ext = file_extension(file_storage.filename)
    if ext not in ALLOWED_FILES:
        return None, None, "Formato no permitido. Usa PDF, PNG o JPG."

    head = file_storage.stream.read(16)
    file_storage.stream.seek(0)
    signatures = ALLOWED_FILES[ext][1]
    if not any(head.startswith(sig) for sig in signatures):
        return None, None, "El contenido del archivo no coincide con su extensión."

    original = secure_filename(file_storage.filename) or f"archivo.{ext}"
    stored = f"{uuid.uuid4().hex}.{ext}"
    file_storage.save(os.path.join(UPLOAD_DIR, stored))
    return stored, original, None


def remove_file(stored_name):
    if not stored_name:
        return
    path = os.path.join(UPLOAD_DIR, os.path.basename(stored_name))
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


# --------------------------------------------------------------------------
# Utilidades de estudiantes
# --------------------------------------------------------------------------
def get_student_or_404(student_id):
    student = get_db().execute(
        "SELECT * FROM students WHERE id = ?", (student_id,)
    ).fetchone()
    if student is None:
        abort(404)
    return student


def validate_student(form, student_id=None):
    data = {
        key: form.get(key, "").strip()
        for key in ("first_name", "last_name", "cedula", "email", "career", "semester")
    }
    errors = {}

    if not data["first_name"]:
        errors["first_name"] = "Ingresa el nombre."
    if not data["last_name"]:
        errors["last_name"] = "Ingresa el apellido."

    if not CEDULA_RE.match(data["cedula"]):
        errors["cedula"] = "La cédula debe tener entre 5 y 20 caracteres (letras, números o guion)."
    else:
        dup = get_db().execute(
            "SELECT id FROM students WHERE cedula = ? AND id != ?",
            (data["cedula"], student_id or 0),
        ).fetchone()
        if dup:
            errors["cedula"] = "Ya existe un estudiante con esa cédula."

    data["email"] = data["email"].lower()
    if not EMAIL_RE.match(data["email"]):
        errors["email"] = "Ingresa un correo válido."

    if not data["career"]:
        errors["career"] = "Ingresa la carrera."

    try:
        semester = int(data["semester"])
        if not 1 <= semester <= 14:
            raise ValueError
        data["semester"] = semester
    except ValueError:
        errors["semester"] = "El semestre debe ser un número entre 1 y 14."

    return data, errors


# --------------------------------------------------------------------------
# Autenticación
# --------------------------------------------------------------------------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if g.user else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("dashboard"))

    form, errors = {}, {}
    if request.method == "POST":
        form = {
            "full_name": request.form.get("full_name", "").strip(),
            "email": request.form.get("email", "").strip().lower(),
        }
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if len(form["full_name"]) < 3:
            errors["full_name"] = "Ingresa tu nombre completo."
        if not EMAIL_RE.match(form["email"]):
            errors["email"] = "Ingresa un correo válido."
        if len(password) < 8:
            errors["password"] = "La contraseña debe tener al menos 8 caracteres."
        if password != confirm:
            errors["confirm_password"] = "Las contraseñas no coinciden."

        if not errors:
            db = get_db()
            try:
                db.execute(
                    "INSERT INTO users (full_name, email, password_hash) VALUES (?, ?, ?)",
                    (form["full_name"], form["email"], generate_password_hash(password)),
                )
                db.commit()
            except sqlite3.IntegrityError:
                errors["email"] = "Ya existe una cuenta con ese correo."
            else:
                flash("Cuenta creada. Ya puedes iniciar sesión.", "success")
                return redirect(url_for("login"))

    return render_template("register.html", form=form, errors=errors)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))

    email = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute(
            "SELECT * FROM users WHERE email = ?", (email,)
        ).fetchone()

        if user is None or not check_password_hash(user["password_hash"], password):
            flash("Correo o contraseña incorrectos.", "danger")
        else:
            session.clear()
            session["user_id"] = user["id"]
            flash(f"Bienvenido, {user['full_name']}.", "success")
            return redirect(url_for("dashboard"))

    return render_template("login.html", email=email)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Sesión cerrada.", "info")
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Panel y búsqueda
# --------------------------------------------------------------------------
@app.route("/dashboard")
@login_required
def dashboard():
    q = request.args.get("q", "").strip()
    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students").fetchone()[0]

    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        students = db.execute(
            """
            SELECT * FROM students
            WHERE first_name LIKE :l ESCAPE '\\'
               OR last_name  LIKE :l ESCAPE '\\'
               OR (first_name || ' ' || last_name) LIKE :l ESCAPE '\\'
               OR cedula     LIKE :l ESCAPE '\\'
               OR email      LIKE :l ESCAPE '\\'
            ORDER BY last_name, first_name
            """,
            {"l": like},
        ).fetchall()
    else:
        students = db.execute(
            "SELECT * FROM students ORDER BY last_name, first_name"
        ).fetchall()

    return render_template("dashboard.html", students=students, q=q, total=total)


# --------------------------------------------------------------------------
# CRUD de estudiantes
# --------------------------------------------------------------------------
@app.route("/students/new", methods=["GET", "POST"])
@login_required
def student_create():
    form, errors = {}, {}
    if request.method == "POST":
        form, errors = validate_student(request.form)
        stored = original = None

        upload = request.files.get("file")
        if not errors:
            stored, original, file_error = save_upload(upload)
            if file_error:
                errors["file"] = file_error

        if not errors:
            db = get_db()
            try:
                db.execute(
                    """
                    INSERT INTO students
                        (first_name, last_name, cedula, email, career, semester,
                         file_name, file_original)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (form["first_name"], form["last_name"], form["cedula"],
                     form["email"], form["career"], form["semester"],
                     stored, original),
                )
                db.commit()
            except sqlite3.IntegrityError:
                remove_file(stored)
                errors["cedula"] = "Ya existe un estudiante con esa cédula."
            else:
                flash("Estudiante registrado correctamente.", "success")
                return redirect(url_for("dashboard"))
        else:
            remove_file(stored)

    return render_template("student_form.html", form=form, errors=errors, student=None)


@app.route("/students/<int:student_id>")
@login_required
def student_detail(student_id):
    student = get_student_or_404(student_id)
    ext = file_extension(student["file_name"])
    return render_template(
        "student_detail.html",
        student=student,
        is_image=ext in IMAGE_EXTENSIONS,
        is_pdf=ext == "pdf",
    )


@app.route("/students/<int:student_id>/edit", methods=["GET", "POST"])
@login_required
def student_edit(student_id):
    student = get_student_or_404(student_id)
    form, errors = dict(student), {}

    if request.method == "POST":
        form, errors = validate_student(request.form, student_id)
        new_stored = new_original = None

        if not errors:
            new_stored, new_original, file_error = save_upload(request.files.get("file"))
            if file_error:
                errors["file"] = file_error

        if not errors:
            stored, original = student["file_name"], student["file_original"]
            replace = new_stored is not None
            remove = request.form.get("remove_file") == "1"
            if replace:
                stored, original = new_stored, new_original
            elif remove:
                stored, original = None, None

            db = get_db()
            try:
                db.execute(
                    """
                    UPDATE students
                       SET first_name = ?, last_name = ?, cedula = ?, email = ?,
                           career = ?, semester = ?, file_name = ?, file_original = ?,
                           updated_at = CURRENT_TIMESTAMP
                     WHERE id = ?
                    """,
                    (form["first_name"], form["last_name"], form["cedula"],
                     form["email"], form["career"], form["semester"],
                     stored, original, student_id),
                )
                db.commit()
            except sqlite3.IntegrityError:
                remove_file(new_stored)
                errors["cedula"] = "Ya existe un estudiante con esa cédula."
            else:
                if (replace or remove) and student["file_name"]:
                    remove_file(student["file_name"])
                flash("Cambios guardados.", "success")
                return redirect(url_for("student_detail", student_id=student_id))
        else:
            remove_file(new_stored)

    return render_template("student_form.html", form=form, errors=errors, student=student)


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@login_required
def student_delete(student_id):
    student = get_student_or_404(student_id)
    db = get_db()
    db.execute("DELETE FROM students WHERE id = ?", (student_id,))
    db.commit()
    remove_file(student["file_name"])
    flash(f"Estudiante {student['first_name']} {student['last_name']} eliminado.", "info")
    return redirect(url_for("dashboard"))


# --------------------------------------------------------------------------
# Archivos (ver / descargar) — solo para usuarios autenticados
# --------------------------------------------------------------------------
@app.route("/students/<int:student_id>/file")
@login_required
def student_file(student_id):
    student = get_student_or_404(student_id)
    if not student["file_name"]:
        abort(404)

    ext = file_extension(student["file_name"])
    mimetype = ALLOWED_FILES.get(ext, ("application/octet-stream", []))[0]
    download = request.args.get("download") == "1"

    response = send_from_directory(
        UPLOAD_DIR,
        student["file_name"],
        mimetype=mimetype,
        as_attachment=download,
        download_name=student["file_original"],
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


# --------------------------------------------------------------------------
# Errores
# --------------------------------------------------------------------------
@app.errorhandler(400)
@app.errorhandler(404)
@app.errorhandler(413)
def handle_error(error):
    messages = {
        400: (getattr(error, "description", None) or "Solicitud inválida."),
        404: "No encontramos la página o el registro que buscas.",
        413: "El archivo supera el límite de 5 MB.",
    }
    return render_template("error.html", code=error.code, message=messages[error.code]), error.code


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1",
            port=5002)
