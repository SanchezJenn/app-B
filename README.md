# Gestión de Estudiantes Universitarios

Aplicación web con **Flask + SQLite + Bootstrap 5**.

## Estructura

```
gestion_estudiantes/
├── app.py                  # Aplicación completa (rutas, BD, validaciones, archivos)
├── requirements.txt        # Dependencias
├── README.md
├── .gitignore
├── instance/               # Se crea sola: base de datos estudiantes.db y clave secreta
├── uploads/                # Archivos subidos (fotos y PDF)
├── static/css/style.css    # Estilos propios sobre Bootstrap
└── templates/
    ├── base.html           # Layout: barra de navegación, mensajes, Bootstrap
    ├── register.html       # Crear cuenta
    ├── login.html          # Iniciar sesión
    ├── dashboard.html      # Panel: lista de estudiantes + búsqueda
    ├── student_form.html   # Crear / editar estudiante (con subida de archivo)
    ├── student_detail.html # Ver estudiante, previsualizar y descargar archivo
    └── error.html          # Páginas de error (400, 404, 413)
```

## Instalación y ejecución

1. Requisito: Python 3.9 o superior.
2. Entra a la carpeta del proyecto:
   ```
   cd gestion_estudiantes
   ```
3. Crea y activa un entorno virtual:
   - Linux / macOS: `python3 -m venv venv && source venv/bin/activate`
   - Windows (PowerShell): `python -m venv venv` y luego `venv\Scripts\Activate.ps1`
4. Instala las dependencias:
   ```
   pip install -r requirements.txt
   ```
5. Ejecuta la aplicación:
   ```
   python app.py
   ```
6. Abre http://127.0.0.1:5000 y crea tu cuenta en "Crear cuenta".

La base de datos y las carpetas necesarias se crean automáticamente al primer arranque.

## Notas

- Límite de subida: 5 MB. Formatos: PDF, PNG, JPG.
- Los archivos solo se pueden ver o descargar con sesión iniciada.
- Para producción: define la variable de entorno `SECRET_KEY`, desactiva `debug=True`
  y sirve la app con Gunicorn/Waitress detrás de HTTPS.
