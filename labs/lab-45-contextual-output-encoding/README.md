# Lab 45 — Codificación Contextual en Renderizado

**Capítulo:** IX (*Aislamiento en el Navegador (Llanthu)*)  
**Cliente ficticio:** Qhawariy Viewer · **Puerto:** `8045/tcp`

El servicio de tarjetas HTML interpola directamente parámetros de consulta en texto HTML, atributos, enlaces y bloques JSON embebidos sin escape contextual ni validación del esquema de URL.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar html.escape(val, quote=True) en contextos HTML y de atributos, serializar datos embebidos con json.dumps neutralizando secuencias de ruptura de etiqueta y restringir esquemas de URL exclusivamente a {http, https}.
