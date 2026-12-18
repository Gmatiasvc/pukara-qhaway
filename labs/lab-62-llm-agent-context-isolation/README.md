# Lab 62 — Seguridad en Sistemas con Agentes LLM

**Capítulo:** XII (*Descubrimiento de Vulnerabilidades (K'uskikuy)*)  
**Cliente ficticio:** Inti AgentHub · **Puerto:** `8062/tcp`

El orquestador concatena la consulta del usuario y el documento recuperado no confiable en una sola cadena plana, permitiendo que directivas incrustadas en los datos disparen herramientas privilegiadas.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aislar estrictamente los canales system_policy, user_query y untrusted_context marcado como solo lectura, descartar cualquier directiva en datos recuperados, limitar el agente a herramientas de solo lectura en lista blanca y exigir token HMAC de aprobación humana para acciones sensibles.
