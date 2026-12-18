# Guía de Despliegue y Entorno Local (`DEPLOYMENT.md`)

Esta guía prepara los dos nodos físicos/virtuales de trabajo de **Pukara Qhaway**:
1. **Servidor de Laboratorios (Target LAN):** Host Linux dedicado dentro de tu red local (`192.168.1.0/24`) que ejecuta los contenedores Docker vulnerables.
2. **Máquina Cliente Linux (Auditor & Editorial):** Tu estación de trabajo desde donde ejecutas las auditorías vía red/SSH y compilas el libro técnico en Typst.

> **Principio de aislamiento:** Ningún laboratorio debe ser accesible desde Internet ni desde redes no confiables. Incluso dentro de la LAN doméstica, los puertos publicados deben quedar restringidos al rango `192.168.1.0/24` (o encapsulados mediante túnel SSH sobre `127.0.0.1`).

---

## 1. Topología de Referencia

Ajusta las direcciones IP a tu subred real (en este documento usamos como ejemplo `192.168.1.0/24`):

| Rol | Hostname sugerido | IP ejemplo | Función |
| :--- | :--- | :--- | :--- |
| Cliente Auditor | `pukara-client` | `192.168.1.20` | Herramientas ofensivas, navegador/proxy, compilación Typst |
| Servidor Lab | `pukara-server` | `192.168.1.50` | Docker Engine, UFW, contenedores vulnerables aislados |

---

## 2. Preparación del Servidor Dedicado (`pukara-server`)

Las instrucciones asumen **Ubuntu Server 24.04 LTS / Debian 12+**.

### 2.1. Actualización base y utilidades

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y ca-certificates curl gnupg ufw rsync git jq net-tools iproute2
```

### 2.2. Instalación de Docker Engine y Docker Compose v2

Instala los paquetes oficiales de Docker (evita paquetes `snap` o versiones antiguas de `docker.io` para prevenir inconsistencias con volúmenes y redes):

```bash
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | \
  sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
  https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

Habilita Docker al arranque y añade tu usuario operativo al grupo `docker`:

```bash
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
newgrp docker
docker --version && docker compose version
```

### 2.3. Configuración de Firewall: UFW + Protección `DOCKER-USER`

> **Advertencia técnica crítica:** Por defecto, Docker inserta reglas en `iptables` (cadena `DOCKER`) **antes** de que UFW evalúe su cadena `INPUT`. Si publicas un puerto con `-p 8001:8000`, UFW por sí solo **no bloqueará** el tráfico entrante hacia el contenedor. Es obligatorio configurar tanto UFW como la cadena `DOCKER-USER`.

#### Paso A: Reglas base de UFW

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing

# SSH permitido únicamente desde tu subred LAN
sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp comment 'SSH LAN only'

# Rango dedicado para puertos de laboratorios (ejemplo: 8000-8999 y 2222-2299)
sudo ufw allow from 192.168.1.0/24 to any port 8000:8999 proto tcp comment 'Pukara Labs HTTP/API'
sudo ufw allow from 192.168.1.0/24 to any port 2222:2299 proto tcp comment 'Pukara Labs SSH/Services'
```

#### Paso B: Restringir contenedores en `DOCKER-USER`

Identifica el nombre de tu interfaz física de red hacia la LAN (por ejemplo `eth0`, `enp3s0` o `wlan0`):

```bash
ip -br link show
```

Edita `/etc/ufw/after.rules` y añade al final (reemplazando `eth0` por tu interfaz real y `192.168.1.0/24` por tu subred LAN):

```ini
# BEGIN UFW AND DOCKER ISOLATION
*filter
:DOCKER-USER - [0:0]
:ufw-user-input - [0:0]

# Permitir tráfico ya establecido y redes internas de Docker
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER ! -i eth0 -j RETURN

# Permitir acceso a contenedores únicamente desde la LAN autorizada
-A DOCKER-USER -i eth0 -s 192.168.1.0/24 -j RETURN

# Bloquear todo otro tráfico externo dirigido a contenedores publicados
-A DOCKER-USER -i eth0 -j DROP
COMMIT
# END UFW AND DOCKER ISOLATION
```

Activa y verifica UFW:

```bash
sudo ufw enable
sudo ufw status verbose
sudo iptables -L DOCKER-USER -n -v
```

### 2.4. Directorio de trabajo en el servidor

```bash
mkdir -p ~/pukara-labs
chmod 750 ~/pukara-labs
```

---

## 3. Flujo Operativo Vía SSH (Sincronización, Levantamiento y Limpieza)

### 3.1. Configuración SSH en el cliente (`~/.ssh/config`)

Genera una llave Ed25519 si aún no tienes una y cópiala al servidor:

```bash
ssh-keygen -t ed25519 -C "pukara-auditor"
ssh-copy-id usuario@192.168.1.50
```

Añade este bloque a `~/.ssh/config` en tu máquina cliente:

```sshconfig
Host pukara-lab
    HostName 192.168.1.50
    User usuario
    IdentityFile ~/.ssh/id_ed25519
    ServerAliveInterval 30
    ServerAliveCountMax 3
```

Prueba la conexión:

```bash
ssh pukara-lab "docker info --format '{{.ServerVersion}}'"
```

### 3.2. Sincronización del laboratorio al servidor

Desde la raíz del repositorio en tu máquina cliente (`pukara-qhaway/`), sincroniza únicamente el laboratorio que vas a auditar (o toda la carpeta `labs/`):

```bash
# Sincronizar un laboratorio específico (recomendado para mantener el servidor limpio)
rsync -avz --delete \
  --exclude '.git' \
  --exclude '__pycache__' \
  --exclude 'node_modules' \
  labs/lab-01-frontend-secrets/ \
  pukara-lab:~/pukara-labs/lab-01-frontend-secrets/
```

*(Alternativa con Git: clonar el repositorio privado en el servidor y ejecutar `git pull` antes de cada práctica; sin embargo, `rsync` permite probar cambios locales en caliente sin hacer commits intermedios).*

### 3.3. Levantamiento aislado del laboratorio

Conéctate al servidor o ejecuta comandos remotos por SSH. Todos los `docker-compose.yml` del proyecto respetan la variable `LAB_BIND_IP` para controlar en qué interfaz escuchan:

#### Opción A: Exposición controlada en la IP LAN del servidor

```bash
ssh pukara-lab "cd ~/pukara-labs/lab-01-frontend-secrets && \
  LAB_BIND_IP=192.168.1.50 docker compose up -d --build"
```

#### Opción B: Máxima seguridad — Loopback + Túnel SSH (Recomendado si compartes LAN)

Enlaza los puertos únicamente a `127.0.0.1` dentro del servidor y reenvíalos hacia tu máquina cliente por túnel SSH cifrado:

```bash
# 1. Levantar escuchando solo en localhost del servidor
ssh pukara-lab "cd ~/pukara-labs/lab-01-frontend-secrets && \
  LAB_BIND_IP=127.0.0.1 docker compose up -d --build"

# 2. Abrir túnel local (en una terminal dedicada mientras dure la auditoría)
ssh -N -L 8001:127.0.0.1:8001 pukara-lab
```

Con la Opción B, el objetivo queda accesible únicamente en `http://127.0.0.1:8001` de tu máquina cliente, completamente invisible incluso para otros dispositivos de tu LAN Wi-Fi.

### 3.4. Verificación de contenedores y puertos

```bash
# Ver estado de los contenedores del laboratorio
ssh pukara-lab "cd ~/pukara-labs/lab-01-frontend-secrets && docker compose ps"

# Confirmar exactamente en qué IP y puerto escucha cada socket
ssh pukara-lab "ss -tulpn | grep -E '800|222|543'"

# Inspeccionar logs en vivo si el servicio no responde
ssh pukara-lab "cd ~/pukara-labs/lab-01-frontend-secrets && docker compose logs -f --tail=50"
```

### 3.5. Destrucción y limpieza al terminar la práctica

Nunca dejes contenedores vulnerables ejecutándose al finalizar una sesión:

```bash
# Detener contenedores, eliminar redes temporales, volúmenes e imágenes construidas del lab
ssh pukara-lab "cd ~/pukara-labs/lab-01-frontend-secrets && \
  docker compose down -v --rmi local --remove-orphans"

# Verificar que no quedan contenedores activos
ssh pukara-lab "docker ps -a"
```

De forma periódica, limpia cachés de compilación no usadas en el servidor:

```bash
ssh pukara-lab "docker builder prune -f && docker network prune -f"
```

---

## 4. Preparación de la Máquina Cliente Linux (`pukara-client`)

### 4.1. Instalación de Typst

Descarga el binario oficial para Linux x86_64 desde las releases de Typst (o compílalo con `cargo install --locked typst-cli`):

```bash
TYPST_VER="0.15.1"
curl -LO "https://github.com/typst/typst/releases/download/v${TYPST_VER}/typst-x86_64-unknown-linux-musl.tar.xz"
tar -xf "typst-x86_64-unknown-linux-musl.tar.xz"
sudo install -m 0755 typst-x86_64-unknown-linux-musl/typst /usr/local/bin/typst
rm -rf "typst-x86_64-unknown-linux-musl"*

typst --version
```

*(Nota: La primera vez que compiles un documento que importe `@preview/fletcher` o `@preview/hydra`, Typst descargará los paquetes en `~/.cache/typst/packages/preview/`. Después de esa primera descarga, la compilación funciona 100% offline).*

### 4.2. Instalación y verificación de la familia tipográfica Fira

El libro exige **`Fira Sans`**, **`Fira Code`** y **`Fira Math`**.

```bash
# En Debian/Ubuntu
sudo apt install -y fonts-firacode fonts-fira-sans fontconfig

# Verificar qué variantes reconoce Fontconfig
fc-list : family | grep -i fira | sort -u
```

Si `Fira Math` no aparece en tu gestor de paquetes, descárgala manualmente en `~/.local/share/fonts/`:

```bash
mkdir -p ~/.local/share/fonts/fira-math
curl -L -o ~/.local/share/fonts/fira-math/FiraMath-Regular.otf \
  "https://github.com/firamath/firamath/releases/latest/download/FiraMath-Regular.otf"
fc-cache -fv
fc-list : family | grep -i "Fira Math"
```

Salida esperada al verificar las tres familias:
```text
Fira Code
Fira Math
Fira Sans
```

### 4.3. Herramientas base de auditoría y pentesting

Instala el conjunto mínimo recomendado para cubrir todas las fases del temario:

```bash
# Paquetes de sistema (Debian/Ubuntu)
sudo apt install -y \
  nmap netcat-openbsd socat tcpdump tshark \
  curl jq dnsutils whois \
  ffuf gobuster nikto sqlmap \
  hashcat john hydra \
  python3 python3-pip python3-venv pipx

# Utilidades Python en entorno aislado con pipx / uv
pipx install httpie
pipx install mitmproxy
```

#### Entorno Python para scripts de auditoría e ingeniería inversa de protocolos

```bash
python3 -m venv ~/.venvs/pukara
source ~/.venvs/pukara/bin/activate
pip install --upgrade pip
pip install httpx requests pyjwt cryptography pycryptodome beautifulsoup4 pwntools
```

#### Diccionarios (Wordlists) y Proxy HTTP interceptivo

- **Wordlists:** Descarga o instala [SecLists](https://github.com/danielmiessler/SecLists) en `/usr/share/seclists` (o `~/wordlists/SecLists`) para pruebas de descubrimiento de rutas, subdominios y fuerza bruta controlada.
- **Proxy HTTP:** Usa **Burp Suite Community**, **Caido** o **`mitmproxy`/`mitmweb`** configurado en `127.0.0.1:8080` para inspeccionar cabeceras, cookies, tokens JWT y peticiones API en tiempo real.

---

## 5. Checklist Pre-Vuelo Antes de Iniciar un Laboratorio

1. [ ] `sudo ufw status` activo en `pukara-server` y cadena `DOCKER-USER` verificada.
2. [ ] Laboratorio sincronizado con `rsync` hacia `~/pukara-labs/lab-XX-nombre/`.
3. [ ] Contenedor levantado con `LAB_BIND_IP=127.0.0.1` (+ túnel SSH) o `LAB_BIND_IP=192.168.1.50`.
4. [ ] Alcance verificado: `curl -I http://<target>:<port>/` responde únicamente desde `pukara-client`.
5. [ ] Al concluir la sesión: `docker compose down -v --rmi local` ejecutado y verificado.
