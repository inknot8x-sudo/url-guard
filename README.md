# URL Guard - Analizador estático de URLs

Aplicación mínima (Express + Frontend) que analiza estáticamente una URL enviada por el usuario para detectar patrones comunes de vulnerabilidad sin realizar peticiones externas. Opcionalmente, puede consultar reputación externa gratuita para sumar señales.

## Guía rápida (para cualquier persona)
1. Copia la dirección (URL) que te hayan enviado.
2. Pégala en el campo de la página y pulsa Analizar.
3. Mira el color y el porcentaje de riesgo:
   - Verde (Seguro): Baja probabilidad de peligro.
   - Amarillo (Sospechoso): Revisa con cuidado o consulta a alguien de confianza.
   - Rojo (Peligroso): No entres ni compartas datos.
4. Si tienes dudas, usa “Copiar JSON” para compartir el informe con soporte/IT.

## Requisitos
- Node.js 18+

## Instalación
```bash
npm install
```

## Ejecución (desarrollo)
```bash
npm run dev
```
Abre `http://localhost:3000` en tu navegador.

## Ejecución (producción)
```bash
npm start
```

## Estructura
```
.
├─ public/
│  ├─ index.html
│  ├─ styles.css
│  └─ main.js
├─ src/
│  ├─ analyzer.js
│  └─ reputation.js
├─ server.js
├─ package.json
└─ README.md
```

## API
- POST `/api/analyze`
  - Body JSON: `{ "url": "..." }`
  - Respuesta (actual):
    ```json
    {
      "url": "...",
      "vulnerabilidades": [ { "tipo": "X", "detalle": "..." } ],
      "riesgo": 0,
      "nivel": "seguro" | "sospechoso" | "peligroso",
      "detalles": [ { "tipo": "X", "detalle": "...", "score": 40 } ],
      "reputation": { "sinking": {"enabled":true,...}, "openphish": {"enabled":true,...} }
    }
    ```

## Lógica de análisis (heurística)
- XSS en parámetros: `javascript:`, `<script>`, `on*=` (incluye codificado y doble codificación).
- Redirecciones externas en parámetros: `redirect`, `url`, `next`, `q`, `target`.
- Phishing/typosquatting: distancia de edición + sustituciones (0→o, 1→l, ...), keywords (`login`, `support`, ...), guiones excesivos, prefijo/sufijo de marca.
- Uso excesivo de `%` y codificaciones múltiples.
- Clasificación por puntuación: `seguro` (<30), `sospechoso` (30–69), `peligroso` (≥70).

## Reputación externa (opcional y gratuita)
- SinkingYachts API: `ENABLE_REPUTATION=1`
- OpenPhish feed: `ENABLE_OPENPHISH=1` (caché 10 min)

## UX Mejorada
- Historial, deep link `?u=`, copiar/compartir, tema claro/oscuro, atajos.

## Seguridad
- Sin llamadas externas obligatorias; reputación opcional con timeout.
- Límite 4096 caracteres en `url`.

## Licencia
MIT
