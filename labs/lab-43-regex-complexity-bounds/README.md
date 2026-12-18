# Lab 43 — Complejidad Exponencial en Expresiones Regulares

**Capítulo:** VIII (*Sistemas Distribuidos Asíncronos (Chaski)*)  
**Cliente ficticio:** Pacha Validator · **Puerto:** `8043/tcp`

El validador evalúa patrones suministrados sin verificar complejidad estructural ni acotar la longitud de entrada, modelando de forma segura el crecimiento exponencial de pasos de retroceso hasta agotar el presupuesto sintético.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Acotar estrictamente la longitud de entrada (<= 64) y patrón, rechazar cuantificadores anidados, alternancias ambiguas repetidas y retro-referencias, y ejecutar la coincidencia mediante autómata finito determinista/Thompson NFA en tiempo lineal O(n).
