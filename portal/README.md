# Pukara Qhaway — Control Plane de Laboratorios

Interfaz web ligera (Python stdlib, sin dependencias externas) para desplegar, detener, inspeccionar logs y validar flags de los laboratorios aislados en `labs/`.

## Arranque recomendado

### Modo seguro por túnel SSH (solo loopback)
En el servidor LAN:
```bash
./scripts/start-portal.sh
```
En tu máquina cliente Linux:
```bash
ssh -N -L 8090:127.0.0.1:8090 pukara-lab
```
Abre `http://127.0.0.1:8090` en tu navegador.

### Modo LAN dedicado (`192.168.1.50`)
Solo tras configurar UFW + `DOCKER-USER` según `docs/DEPLOYMENT.md`:
```bash
PORTAL_BIND_IP=192.168.1.50 PORTAL_PORT=8090 ./scripts/start-portal.sh
```

## Pruebas unitarias
```bash
python3 -m unittest discover -s portal/tests -v
```
