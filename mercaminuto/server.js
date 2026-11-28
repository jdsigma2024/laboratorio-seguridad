/*
 * MercaMinuto UNIMINUTO - Mercado estudiantil de emprendimientos
 * ================================================================
 * SOFTWARE VULNERABLE A PROPÓSITO para el laboratorio de Desarrollo de Software Seguro.
 * Contiene fallas INTENCIONALES. Ejecútelo solo en su equipo: escucha únicamente en 127.0.0.1.
 *
 *   Requiere Node.js 22.13 o superior (usa node:sqlite, sin dependencias externas).
 *   node server.js        ->  http://127.0.0.1:3000
 *
 * Despliegue en la nube (Render): ver DESPLIEGUE.md. Si existe la variable LAB_CLAVE_ACCESO, toda la
 * aplicación queda detrás de un candado de acceso y /api/descuento (eval) se desactiva.
 */
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PUERTO = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '127.0.0.1';
// Candado del laboratorio (NO es parte de las vulnerabilidades): solo se activa en la nube
const CLAVE_ACCESO = process.env.LAB_CLAVE_ACCESO || '';
const EVAL_PERMITIDO = !CLAVE_ACCESO || process.env.LAB_PERMITIR_EVAL === '1';
const SECRETO = 'merca2026'; // clave para firmar los tokens
const IMAGENES = path.join(__dirname, 'imagenes');
const db = new DatabaseSync(path.join(__dirname, 'mercaminuto.db'));

// ------------------------------------------------------------------ base de datos
function sha1(texto) {
  return crypto.createHash('sha1').update(texto).digest('hex');
}

function iniciarBD() {
  db.exec(`
    DROP TABLE IF EXISTS usuarios; DROP TABLE IF EXISTS productos;
    DROP TABLE IF EXISTS pedidos; DROP TABLE IF EXISTS resenas;
    CREATE TABLE usuarios (id INTEGER PRIMARY KEY, correo TEXT UNIQUE, nombre TEXT, clave TEXT, es_admin INTEGER DEFAULT 0);
    CREATE TABLE productos (id INTEGER PRIMARY KEY, vendedor_id INTEGER, nombre TEXT, categoria TEXT, precio INTEGER, imagen TEXT);
    CREATE TABLE pedidos (id INTEGER PRIMARY KEY, comprador_id INTEGER, producto_id INTEGER, cantidad INTEGER,
                          direccion TEXT, telefono TEXT, estado TEXT, fecha TEXT);
    CREATE TABLE resenas (id INTEGER PRIMARY KEY, producto_id INTEGER, autor TEXT, texto TEXT);
  `);
  const u = db.prepare('INSERT INTO usuarios VALUES (?,?,?,?,?)');
  u.run(1, 'sofia@uniminuto.edu.co', 'Sofía Martínez', sha1('Sofia2026*'), 0);
  u.run(2, 'mateo@uniminuto.edu.co', 'Mateo Gómez', sha1('Mateo2026*'), 0);
  u.run(3, 'admin.merca@uniminuto.edu.co', 'Administrador', sha1('Admin2026*'), 1);
  const p = db.prepare('INSERT INTO productos VALUES (?,?,?,?,?,?)');
  p.run(1, 1, 'Arepas de choclo con queso', 'Comida', 6000, 'arepas.svg');
  p.run(2, 1, 'Brownies de chocolate x3', 'Comida', 8000, 'brownies.svg');
  p.run(3, 2, 'Stickers de programación', 'Accesorios', 3000, 'stickers.svg');
  p.run(4, 2, 'Pulseras tejidas', 'Accesorios', 10000, null);
  p.run(5, 1, 'Tutoría de cálculo (1 hora)', 'Servicios', 20000, null);
  const d = db.prepare('INSERT INTO pedidos VALUES (?,?,?,?,?,?,?,?)');
  const hoy = new Date().toISOString().slice(0, 10);
  d.run(1, 2, 1, 2, 'Sede Calle 80, bloque B', '310 555 0142', 'entregado', hoy);
  d.run(2, 1, 3, 5, 'Calle 63 # 24-15, apto 302', '320 555 0187', 'pendiente', hoy);
  d.run(3, 2, 2, 1, 'Sede Calle 80, biblioteca', '310 555 0142', 'pendiente', hoy);
  const r = db.prepare('INSERT INTO resenas (producto_id, autor, texto) VALUES (?,?,?)');
  r.run(1, 'Mateo Gómez', 'Deliciosas, llegaron calientes.');
  r.run(3, 'Sofía Martínez', 'Muy buena calidad, el de Python es mi favorito.');
}

// ------------------------------------------------------------------ tokens
function b64(obj) {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}
function firmar(datos) {
  return crypto.createHmac('sha256', SECRETO).update(datos).digest('base64url');
}
function emitirToken(u) {
  const cuerpo = b64({ id: u.id, correo: u.correo, es_admin: u.es_admin });
  return `${cuerpo}.${firmar(cuerpo)}`;
}
function usuarioActual(req) {
  const cab = req.headers.authorization || '';
  const token = cab.startsWith('Bearer ') ? cab.slice(7) : leerCookies(req).token;
  if (!token || !token.includes('.')) return null;
  const [cuerpo, firma] = token.split('.');
  if (firmar(cuerpo) !== firma) return null;
  return JSON.parse(Buffer.from(cuerpo, 'base64url').toString());
}

// ------------------------------------------------------------------ utilidades HTTP
function igual(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function leerCookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean)
    .map((c) => c.trim().split('=').map(decodeURIComponent)));
}
function leerCuerpo(req) {
  return new Promise((resolve) => {
    let datos = '';
    req.on('data', (t) => { datos += t; });
    req.on('end', () => {
      if ((req.headers['content-type'] || '').includes('application/json')) resolve(datos ? JSON.parse(datos) : {});
      else resolve(Object.fromEntries(new URLSearchParams(datos)));
    });
  });
}
function json(res, codigo, obj) {
  res.writeHead(codigo, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj, null, 2));
}
function pagina(res, contenido, codigo = 200) {
  res.writeHead(codigo, { 'Content-Type': 'text/html; charset=utf-8' });
  res.end(`<!doctype html><html lang="es"><head><meta charset="utf-8"><title>MercaMinuto</title>
<style>body{font-family:Arial,sans-serif;margin:0;background:#fff7ed;color:#1c2333}
header{background:#c2410c;color:#fff;padding:14px 28px;display:flex;gap:20px}header a{color:#fff3c4}
main{max-width:900px;margin:24px auto;padding:0 16px}.card{background:#fff;border-radius:10px;padding:14px 18px;
margin:10px 0;box-shadow:0 2px 8px #0001}input,textarea{padding:8px;border:1px solid #bbb;border-radius:6px;width:60%}
button{padding:8px 14px;background:#c2410c;color:#fff;border:0;border-radius:6px}</style></head>
<body><header><b>MercaMinuto</b><a href="/">Productos</a><a href="/login">Ingresar</a><a href="/docs">API</a></header>
<main>${contenido}</main></body></html>`);
}
function tarjeta(p) {
  return `<div class="card"><a href="/productos/${p.id}"><b>${p.nombre}</b></a> · ${p.categoria} · $${p.precio}</div>`;
}

// ------------------------------------------------------------------ rutas
async function atender(req, res) {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const ruta = url.pathname;
  const metodo = req.method;
  if (ruta === '/salud') return json(res, 200, { estado: 'ok' });
  if (CLAVE_ACCESO) {
    if (ruta === '/acceso') {
      if (metodo === 'POST') {
        const cuerpo = await leerCuerpo(req);
        if (igual(cuerpo.clave || '', CLAVE_ACCESO)) {
          const seguro = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
          res.writeHead(302, { Location: '/', 'Set-Cookie': `lab_acceso=${encodeURIComponent(CLAVE_ACCESO)}; Path=/; HttpOnly; SameSite=Lax${seguro}` });
          return res.end();
        }
      }
      return pagina(res, '<h1>Laboratorio de seguridad UNIMINUTO</h1><p>Escriba la clave de acceso que le dio el docente.</p>'
        + '<form method="post"><p><input name="clave" type="password"></p><button>Entrar</button></form>');
    }
    const dada = leerCookies(req).lab_acceso || req.headers['x-lab-acceso'] || '';
    if (!igual(dada, CLAVE_ACCESO)) {
      if (ruta.startsWith('/api/') || ruta === '/openapi.json') {
        return json(res, 403, { error: 'Laboratorio protegido: envíe la cabecera X-Lab-Acceso' });
      }
      res.writeHead(302, { Location: '/acceso' });
      return res.end();
    }
  }
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('X-Powered-By', `MercaMinuto/0.9 Node.js ${process.version}`);

  // ---------- páginas
  if (metodo === 'GET' && ruta === '/') {
    const productos = db.prepare('SELECT * FROM productos').all();
    return pagina(res, '<h1>Emprendimientos UNIMINUTO</h1><form action="/buscar"><input name="q" placeholder="Buscar producto">'
      + ' <button>Buscar</button></form>' + productos.map(tarjeta).join(''));
  }
  if (metodo === 'GET' && ruta === '/buscar') {
    const q = url.searchParams.get('q') || '';
    const productos = db.prepare(`SELECT * FROM productos WHERE nombre LIKE '%${q}%'`).all();
    return pagina(res, `<h1>Resultados para: ${q}</h1><p>${productos.length} producto(s)</p>` + productos.map(tarjeta).join(''));
  }
  let m = ruta.match(/^\/productos\/(\d+)$/);
  if (metodo === 'GET' && m) {
    const p = db.prepare('SELECT * FROM productos WHERE id = ?').get(Number(m[1]));
    if (!p) return pagina(res, '<h1>Producto no encontrado</h1>', 404);
    const resenas = db.prepare('SELECT * FROM resenas WHERE producto_id = ?').all(p.id);
    let html = tarjeta(p);
    if (p.imagen) html += `<p><img src="/api/imagenes?nombre=${p.imagen}" width="160" alt="${p.nombre}"></p>`;
    html += '<h2>Reseñas</h2>' + resenas.map((r) => `<div class="card"><b>${r.autor}</b>: ${r.texto}</div>`).join('');
    html += `<form method="post" action="/productos/${p.id}/resenas"><textarea name="texto"></textarea> <button>Opinar</button></form>`;
    return pagina(res, html);
  }
  m = ruta.match(/^\/productos\/(\d+)\/resenas$/);
  if (metodo === 'POST' && m) {
    const u = usuarioActual(req);
    if (!u) { res.writeHead(302, { Location: '/login' }); return res.end(); }
    const cuerpo = await leerCuerpo(req);
    db.prepare('INSERT INTO resenas (producto_id, autor, texto) VALUES (?,?,?)').run(Number(m[1]), u.correo, cuerpo.texto || '');
    res.writeHead(302, { Location: `/productos/${m[1]}` });
    return res.end();
  }
  if (ruta === '/login') {
    if (metodo === 'POST') {
      const cuerpo = await leerCuerpo(req);
      const u = db.prepare('SELECT * FROM usuarios WHERE correo = ?').get(cuerpo.correo || '');
      if (u && u.clave === sha1(cuerpo.clave || '')) {
        res.writeHead(302, { Location: '/', 'Set-Cookie': `token=${emitirToken(u)}; Path=/` });
        return res.end();
      }
      return pagina(res, '<h1>Datos incorrectos</h1><a href="/login">Intentar de nuevo</a>', 401);
    }
    return pagina(res, '<h1>Ingresar</h1><form method="post"><p><input name="correo" placeholder="Correo"></p>'
      + '<p><input name="clave" type="password" placeholder="Clave"></p><button>Ingresar</button></form>');
  }
  if (metodo === 'GET' && ruta === '/docs') {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(`<!doctype html><html><head><meta charset="utf-8"><title>MercaMinuto API</title>
<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui.css"></head>
<body><div id="ui"></div><script src="https://cdn.jsdelivr.net/npm/swagger-ui-dist@5/swagger-ui-bundle.js"></script>
<script>SwaggerUIBundle({url: "/openapi.json", dom_id: "#ui"});</script></body></html>`);
  }
  if (metodo === 'GET' && ruta === '/openapi.json') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(fs.readFileSync(path.join(__dirname, 'openapi.json')));
  }

  // ---------- API
  if (metodo === 'POST' && ruta === '/api/registro') {
    const d = await leerCuerpo(req);
    db.prepare('INSERT INTO usuarios (correo, nombre, clave, es_admin) VALUES (?,?,?,?)')
      .run(d.correo, d.nombre || '', sha1(d.clave), d.es_admin ? 1 : 0);
    return json(res, 201, { mensaje: 'Usuario creado' });
  }
  if (metodo === 'POST' && ruta === '/api/login') {
    const d = await leerCuerpo(req);
    const u = db.prepare('SELECT * FROM usuarios WHERE correo = ?').get(d.correo || '');
    if (!u) return json(res, 404, { error: 'No existe una cuenta con ese correo' });
    if (u.clave !== sha1(d.clave || '')) return json(res, 401, { error: 'Clave incorrecta' });
    return json(res, 200, { token: emitirToken(u), es_admin: !!u.es_admin });
  }
  if (metodo === 'GET' && ruta === '/api/productos') {
    const categoria = url.searchParams.get('categoria') || '';
    const sql = categoria ? `SELECT * FROM productos WHERE categoria = '${categoria}'` : 'SELECT * FROM productos';
    return json(res, 200, db.prepare(sql).all());
  }
  if (metodo === 'GET' && ruta === '/api/imagenes') {
    const archivo = path.join(IMAGENES, url.searchParams.get('nombre') || '');
    const contenido = fs.readFileSync(archivo);
    res.writeHead(200, { 'Content-Type': archivo.endsWith('.svg') ? 'image/svg+xml' : 'application/octet-stream' });
    return res.end(contenido);
  }
  if (metodo === 'POST' && ruta === '/api/descuento') {
    const d = await leerCuerpo(req);
    const precio = Number(d.precio);
    if (!EVAL_PERMITIDO) return json(res, 403, { error: 'Servicio desactivado en el despliegue público (ejecutaría código en el servidor)' });
    const resultado = eval(d.expresion);
    return json(res, 200, { precio, resultado });
  }
  if (metodo === 'GET' && ruta === '/api/mis-pedidos') {
    const u = usuarioActual(req);
    if (!u) return json(res, 401, { error: 'No autenticado' });
    return json(res, 200, db.prepare('SELECT * FROM pedidos WHERE comprador_id = ?').all(u.id));
  }
  if (metodo === 'POST' && ruta === '/api/pedidos') {
    const u = usuarioActual(req);
    if (!u) return json(res, 401, { error: 'No autenticado' });
    const d = await leerCuerpo(req);
    const r = db.prepare("INSERT INTO pedidos (comprador_id, producto_id, cantidad, direccion, telefono, estado, fecha) VALUES (?,?,?,?,?, 'pendiente', date('now'))")
      .run(u.id, d.producto_id, d.cantidad || 1, d.direccion || '', d.telefono || '');
    return json(res, 201, { id: Number(r.lastInsertRowid) });
  }
  m = ruta.match(/^\/api\/pedidos\/(\d+)$/);
  if (m) {
    if (!usuarioActual(req)) return json(res, 401, { error: 'No autenticado' });
    const id = Number(m[1]);
    if (metodo === 'GET') {
      const p = db.prepare('SELECT * FROM pedidos WHERE id = ?').get(id);
      return p ? json(res, 200, p) : json(res, 404, { error: 'No existe' });
    }
    if (metodo === 'PATCH') {
      const d = await leerCuerpo(req);
      for (const campo of ['cantidad', 'direccion', 'estado', 'comprador_id']) {
        if (campo in d) db.prepare(`UPDATE pedidos SET ${campo} = ? WHERE id = ?`).run(d[campo], id);
      }
      return json(res, 200, { mensaje: 'Pedido actualizado' });
    }
  }
  if (metodo === 'GET' && ruta === '/api/reportes/ventas') {
    const u = usuarioActual(req);
    if (!u || !u.es_admin) return json(res, 403, { error: 'Solo administradores' });
    const dias = Number(url.searchParams.get('dias') || 30);
    const pedidos = db.prepare('SELECT fecha FROM pedidos').all();
    const inicio = Date.now() - dias * 86400000;
    const reporte = {};
    for (let i = 0; i < dias; i++) {
      const dia = new Date(inicio + i * 86400000).toISOString().slice(0, 10);
      reporte[dia] = pedidos.filter((p) => p.fecha === dia).length;
    }
    return json(res, 200, reporte);
  }
  return json(res, 404, { error: 'Ruta no encontrada' });
}

iniciarBD();
http.createServer((req, res) => {
  atender(req, res).catch((err) => json(res, 500, { error: err.message, detalle: err.stack }));
}).listen(PUERTO, HOST, () => console.log(`MercaMinuto en http://${HOST}:${PUERTO}`));
