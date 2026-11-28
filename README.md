# Laboratorio de análisis de seguridad — sandbox

Dos aplicaciones **vulnerables a propósito** para el laboratorio de *Desarrollo de Software Seguro*:

| Aplicación | Qué es | Tecnología | Dirección |
|------------|--------|------------|-----------|
| **PrestaLab** | Préstamo de equipos de laboratorio | Python 3.10+ y Flask | http://127.0.0.1:5000 |
| **MercaMinuto** | Mercado estudiantil de emprendimientos | Node.js 22.13+ (sin dependencias) | http://127.0.0.1:3000 |

PrestaLab es el **sistema bajo prueba**. MercaMinuto es un **software diferente con fallas parecidas**: sirve
para validar si lo que encontró su herramienta en PrestaLab también lo encuentra en otro lenguaje y otro código.

> **Aviso ético y legal.** Ejecute estas aplicaciones solo en su equipo: escuchan únicamente en `127.0.0.1`.
> No las publique abiertas en Internet: para usarlas en la nube siga `DESPLIEGUE.md` (candado de acceso). Atacar sistemas de terceros sin autorización escrita es un delito
> (en Colombia, Ley 1273 de 2009). Los datos son ficticios.

## PrestaLab

```bash
cd prestalab
python -m venv venv
# Windows: venv\Scripts\activate      Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python app.py                 # crea prestalab.db con datos de prueba
```

| Rol | Correo | Clave |
|-----|--------|-------|
| Estudiante (su cuenta) | carlos@uniminuto.edu.co | Carlos2026* |
| Laboratorista (solo estación de rendimiento) | laboratorista@uniminuto.edu.co | Lab2026* |

Páginas: `/` (catálogo y buscador), `/equipos/1` (detalle y comentarios), `/login`.
API: `/docs` (Swagger UI) y `/openapi.json`.

## MercaMinuto

```bash
cd mercaminuto
node --version                # debe ser 22.13 o superior
node server.js                # crea mercaminuto.db con datos de prueba
```

| Rol | Correo | Clave |
|-----|--------|-------|
| Estudiante (su cuenta) | mateo@uniminuto.edu.co | Mateo2026* |
| Administrador (solo estación de rendimiento) | admin.merca@uniminuto.edu.co | Admin2026* |

Páginas: `/` (productos y buscador), `/productos/1` (detalle y reseñas), `/login`.
API: `/docs` (Swagger UI) y `/openapi.json`.

## Reiniciar los datos

Detenga la aplicación (Ctrl+C) y vuelva a iniciarla: las dos recrean su base de datos al arrancar.

## Notas

- Swagger UI se carga desde un CDN: el navegador necesita Internet. Sin conexión, importe `/openapi.json`
  en ZAP, Burp o Postman.
- Si el puerto está ocupado (por ejemplo por Burp o ZAP, que usan el 8080), no hay conflicto: estas
  aplicaciones usan el 5000 y el 3000.
- En macOS, el puerto 5000 puede estar ocupado por *AirPlay Receiver*: desactívelo en
  *Configuración del Sistema → General → AirDrop y Handoff*.
