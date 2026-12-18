# Lab 68 — Gobierno de Elevación y Tareas Programadas

**Capítulo:** XIV (*Seguridad en el Núcleo Linux (Pukara)*)  
**Cliente ficticio:** Mayu PolicyEvaluator · **Puerto:** `8068/tcp`

El evaluador de políticas sudoers y tareas programadas autoriza invocaciones con comodines de argumentos (*), ejecutables sin ruta absoluta o guiones alojados en directorios con permisos permisivos (0777), sin exigir NOEXEC ni propiedad exclusiva de root.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Restringir la delegación a una lista blanca exacta de binarios con ruta absoluta sin comodines, exigir el atributo NOEXEC, verificar propiedad owner == "root" y comprobar permisos estrictos sin escritura de grupo ni de terceros (mode & 0o022 == 0).
