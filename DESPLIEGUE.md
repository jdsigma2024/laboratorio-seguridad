# Desplegar PrestaLab y MercaMinuto en Render

Son aplicaciones **vulnerables a propósito**. Publicarlas abiertas en Internet permitiría que cualquiera
las use para leer archivos del servidor o (en MercaMinuto) ejecutar código. Por eso, en la nube:

- Se activa un **candado de acceso**: con la variable `LAB_CLAVE_ACCESO`, nadie entra sin la clave del curso.
  El candado no es parte de las vulnerabilidades del laboratorio.
- **`/api/descuento` (eval) se desactiva** en MercaMinuto.
- PrestaLab corre con **gunicorn**, sin el depurador de Werkzeug (en la nube no aparece el traceback C11).
- Las bases de datos se **recrean en cada arranque**: lo que hagan los estudiantes se pierde al reiniciar.

## 1. Subir el proyecto a GitHub

La carpeta `laboratorio-seguridad` debe ser la **raíz** del repositorio (allí está `render.yaml`).
Use un repositorio **privado**.

```bash
cd laboratorio-seguridad
git init
git add .
git commit -m "Laboratorio de seguridad: PrestaLab y MercaMinuto"
git branch -M main
git remote add origin https://github.com/<su-usuario>/laboratorio-seguridad.git
git push -u origin main
```

## 2. Crear los dos servicios con el Blueprint

1. En https://dashboard.render.com → **New** → **Blueprint**.
2. Conecte el repositorio `laboratorio-seguridad`. Render lee `render.yaml` y muestra dos servicios:
   `prestalab` (Python) y `mercaminuto` (Node.js).
3. Le pedirá `LAB_CLAVE_ACCESO` para cada servicio: escriba la clave que dará al curso
   (por ejemplo `Lab-Seguro-2026`). Puede ser la misma en los dos.
4. **Apply**. En 2 a 5 minutos quedan en direcciones como:
   - `https://prestalab-xxxx.onrender.com`
   - `https://mercaminuto-xxxx.onrender.com`

## 3. Comprobar

- `https://.../salud` responde `{"estado": "ok"}` (no pide clave).
- `https://.../` lleva a la página **/acceso**: escriba la clave y entra a la aplicación.
- Desde el paquete del docente:

```bash
PRESTALAB_URL=https://prestalab-xxxx.onrender.com MERCA_URL=https://mercaminuto-xxxx.onrender.com \
LAB_CLAVE_ACCESO=Lab-Seguro-2026 python verificar_vulnerabilidades.py
```

Debe confirmar 24 de 26 (no aplican C11 de PrestaLab ni C13 de MercaMinuto).

## 4. Cómo usan los estudiantes la versión en la nube

| Herramienta | Qué hacer con el candado |
|-------------|--------------------------|
| Navegador / Burp | Entrar una vez por `/acceso`: queda la cookie `lab_acceso`. |
| ZAP | *Tools → Options → Replacer*: agregar la cabecera `X-Lab-Acceso` con la clave (además de `Authorization`). |
| curl / Postman | Agregar `-H "X-Lab-Acceso: <clave>"` a cada petición. |
| Swagger UI (`/docs`) | Entrar antes por `/acceso` en el mismo navegador. |

## Avisos importantes

- **Estación D (rendimiento): siempre en local.** No haga pruebas de carga contra Render: el plan gratuito
  tiene 0,1 CPU y 512 MB, y las pruebas de carga contra la plataforma pueden violar sus condiciones de uso.
- **Todos comparten la misma instancia**: un XSS almacenado o un préstamo modificado por un equipo lo ven
  todos. Para la Fase 1 es mejor que cada equipo use su copia local; la nube sirve para demostraciones,
  la plenaria o los equipos que no logren instalar Python o Node.js.
- El plan gratuito **se duerme** tras unos 15 minutos sin uso; la primera visita tarda alrededor de un minuto.
- No guarde secretos reales en las variables de entorno: el path traversal (C8) permite leer archivos del
  servidor, incluidas sus variables.
- **Apague o suspenda los servicios** (Settings → Suspend) al terminar el laboratorio.

## ¿Y Vercel?

No se recomienda para estos dos proyectos. Vercel ejecuta funciones *serverless*: no mantiene un proceso
encendido, el disco es de solo lectura (salvo `/tmp`) y cada instancia tendría su propia base SQLite,
así que los datos cambiarían entre peticiones. MercaMinuto, además, es un servidor `node:http` completo que
habría que reescribir como funciones. Render ejecuta los dos tal como están.
