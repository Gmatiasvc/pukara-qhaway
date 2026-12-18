# Lab 36 — Validación de Archivos Cargados

**Capítulo:** VII (*Fronteras de Ejecución en Servidor (Yaykuy)*)  
**Cliente ficticio:** Wasi Uploads · **Puerto:** `8036/tcp`

El servicio recibe cargas codificadas en Base64 y registra los archivos confiando únicamente en el filename y content_type declarados por el cliente, sin inspeccionar la cabecera binaria real ni aislar los nombres almacenados.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Decodificar Base64 en modo estricto, limitar el tamaño máximo a 65536 bytes, verificar cabeceras mágicas reales (%PDF- o PNG), descartar el filename del cliente y asignar un identificador UUID con extensión derivada del tipo binario real.
