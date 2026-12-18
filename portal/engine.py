"""Motor de orquestación, briefings Red Team y flags dinámicas para laboratorios Docker."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import threading
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_LABS_DIR = REPO_ROOT / "labs"
DEFAULT_STATE_FILE = Path(__file__).resolve().parent / ".state.json"

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


class PortalError(Exception):
    """Error controlado con código HTTP asociado."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def default_runner(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    """Ejecuta subprocesos sin intérprete shell."""
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
        check=False,
    )


def validate_private_bind_ip(raw_ip: str | None) -> str:
    """Valida que la IP de enlace pertenezca exclusivamente a loopback o red privada."""
    candidate = (raw_ip or "127.0.0.1").strip()
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise PortalError(f"IP de enlace inválida: {candidate}", status_code=400) from exc
    if ip.version != 4 or ip.is_unspecified or ip.is_multicast or not (ip.is_loopback or ip.is_private):
        raise PortalError(
            "Por seguridad de aislamiento solo se permiten IPs IPv4 privadas o 127.0.0.1.",
            status_code=400,
        )
    return str(ip)


@dataclass(frozen=True)
class LabSpec:
    id: str
    directory: Path
    manifest: dict[str, Any]

    @property
    def compose_project(self) -> str:
        return f"pq-{self.id}"

    @property
    def slug(self) -> str:
        return str(self.manifest.get("slug") or self.id).replace("-", "_")


class LabControlPlane:
    """Gestiona el catálogo, estado, despliegues Docker y validación de flags."""

    def __init__(
        self,
        labs_dir: Path = DEFAULT_LABS_DIR,
        state_file: Path = DEFAULT_STATE_FILE,
        runner: CommandRunner = default_runner,
    ) -> None:
        self.labs_dir = labs_dir
        self.state_file = state_file
        self.runner = runner
        self._lock = threading.Lock()

    def discover_labs(self) -> dict[str, LabSpec]:
        specs: list[LabSpec] = []
        if not self.labs_dir.exists():
            return {}
        for manifest_path in sorted(self.labs_dir.glob("lab-*/lab.json")):
            lab_dir = manifest_path.parent
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            lab_id = str(data.get("id") or lab_dir.name)
            specs.append(LabSpec(id=lab_id, directory=lab_dir, manifest=data))
        specs.sort(key=lambda s: (int(s.manifest.get("book", 99)), str(s.manifest.get("number", s.id))))
        return {spec.id: spec for spec in specs}

    def _get_spec(self, lab_id: str) -> LabSpec:
        catalog = self.discover_labs()
        if lab_id not in catalog:
            raise PortalError(f"Laboratorio no encontrado: {lab_id}", status_code=404)
        return catalog[lab_id]

    def _load_state(self) -> dict[str, Any]:
        if not self.state_file.exists():
            return {"active": {}, "completed": {}}
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            return {
                "active": dict(data.get("active", {})),
                "completed": dict(data.get("completed", {})),
            }
        except (OSError, json.JSONDecodeError):
            return {"active": {}, "completed": {}}

    def _save_state(self, state: dict[str, Any]) -> None:
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.state_file.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp_path.replace(self.state_file)

    def check_docker_health(self) -> dict[str, Any]:
        try:
            res = self.runner(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"docker_available": False, "docker_version": None, "detail": str(exc)}
        if res.returncode != 0:
            err = (res.stderr or res.stdout or "Docker daemon inaccesible").strip()
            return {"docker_available": False, "docker_version": None, "detail": err}
        return {"docker_available": True, "docker_version": res.stdout.strip(), "detail": "ok"}

    def _compose_file(self, spec: LabSpec, mode: str) -> Path:
        if mode == "vulnerable":
            path = spec.directory / "docker-compose.yml"
        elif mode == "patched":
            path = spec.directory / "docker-compose.patched.yml"
        else:
            raise PortalError(f"Modo inválido: {mode}", status_code=400)
        if not path.exists():
            raise PortalError(f"No existe archivo compose para modo '{mode}'", status_code=404)
        return path

    def _inspect_live_services(self, spec: LabSpec, mode: str) -> dict[str, Any]:
        compose_path = spec.directory / (
            "docker-compose.patched.yml" if mode == "patched" else "docker-compose.yml"
        )
        if not compose_path.exists():
            return {"status": "stopped", "running_count": 0, "services": []}
        try:
            res = self.runner(
                [
                    "docker",
                    "compose",
                    "-p",
                    spec.compose_project,
                    "-f",
                    str(compose_path),
                    "ps",
                    "--format",
                    "json",
                ],
                cwd=spec.directory,
                timeout=8,
            )
        except (OSError, subprocess.TimeoutExpired):
            return {"status": "unknown", "running_count": 0, "services": []}

        if res.returncode != 0 or not res.stdout.strip():
            return {"status": "stopped", "running_count": 0, "services": []}

        services: list[dict[str, str]] = []
        raw_out = res.stdout.strip()
        try:
            parsed = json.loads(raw_out)
            items = parsed if isinstance(parsed, list) else [parsed]
        except json.JSONDecodeError:
            items = []
            for line in raw_out.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    items.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

        for item in items:
            services.append(
                {
                    "name": str(item.get("Service") or item.get("Name") or ""),
                    "state": str(item.get("State") or "unknown").lower(),
                    "status": str(item.get("Status") or ""),
                }
            )
        running = sum(1 for svc in services if svc["state"] == "running")
        if running > 0:
            status = "running"
        elif services:
            status = "degraded"
        else:
            status = "stopped"
        return {"status": status, "running_count": running, "services": services}

    def list_labs(self) -> list[dict[str, Any]]:
        catalog = self.discover_labs()
        with self._lock:
            state = self._load_state()
        docker_ok = self.check_docker_health()["docker_available"]
        result: list[dict[str, Any]] = []
        for lab_id, spec in catalog.items():
            active_meta = state["active"].get(lab_id)
            mode = active_meta["mode"] if active_meta else "vulnerable"
            live = (
                self._inspect_live_services(spec, mode)
                if docker_ok
                else {"status": "stopped" if not active_meta else "docker_offline", "running_count": 0, "services": []}
            )
            completed_meta = state["completed"].get(lab_id)
            manifest_public = {
                k: v for k, v in spec.manifest.items() if k not in ("default_flag", "hints", "remediation_summary")
            }
            result.append(
                {
                    **manifest_public,
                    "has_patched_mode": (spec.directory / "docker-compose.patched.yml").exists(),
                    "deployment": {
                        "status": live["status"],
                        "mode": active_meta["mode"] if active_meta else None,
                        "bind_ip": active_meta.get("bind_ip") if active_meta else None,
                        "started_at": active_meta.get("started_at") if active_meta else None,
                        "running_count": live["running_count"],
                        "services": live["services"],
                    },
                    "completed": bool(completed_meta),
                    "completed_at": completed_meta.get("completed_at") if completed_meta else None,
                    "hints_count": len(spec.manifest.get("hints", [])),
                }
            )
        return result

    def deploy_lab(
        self,
        lab_id: str,
        *,
        mode: str = "vulnerable",
        bind_ip: str = "127.0.0.1",
        stop_others: bool = True,
    ) -> dict[str, Any]:
        spec = self._get_spec(lab_id)
        safe_ip = validate_private_bind_ip(bind_ip)
        compose_path = self._compose_file(spec, mode)

        if stop_others:
            with self._lock:
                other_ids = [oid for oid in self._load_state()["active"] if oid != lab_id]
            for other_id in other_ids:
                if other_id in self.discover_labs():
                    try:
                        self.stop_lab(other_id)
                    except PortalError:
                        pass

        dynamic_flag = (
            f"PQ{{{spec.slug}_{secrets.token_hex(4)}}}"
            if mode == "vulnerable"
            else str(spec.manifest.get("default_flag", f"PQ{{{spec.slug}_patched}}"))
        )
        res = self.runner(
            [
                "docker",
                "compose",
                "-p",
                spec.compose_project,
                "-f",
                str(compose_path),
                "up",
                "-d",
                "--build",
            ],
            cwd=spec.directory,
            env={"LAB_BIND_IP": safe_ip, "PUKARA_FLAG": dynamic_flag},
            timeout=180,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "Error ejecutando docker compose up").strip()
            raise PortalError(f"Fallo al desplegar {lab_id}: {detail}", status_code=500)

        with self._lock:
            state = self._load_state()
            state["active"][lab_id] = {
                "mode": mode,
                "bind_ip": safe_ip,
                "flag": dynamic_flag,
                "started_at": datetime.now(timezone.utc).isoformat(),
            }
            self._save_state(state)

        return {
            "ok": True,
            "lab_id": lab_id,
            "mode": mode,
            "bind_ip": safe_ip,
            "output": (res.stdout + "\n" + res.stderr).strip(),
        }

    def stop_lab(self, lab_id: str) -> dict[str, Any]:
        spec = self._get_spec(lab_id)
        with self._lock:
            active_meta = self._load_state()["active"].get(lab_id)
        mode = active_meta["mode"] if active_meta else "vulnerable"
        compose_path = self._compose_file(spec, mode)

        res = self.runner(
            [
                "docker",
                "compose",
                "-p",
                spec.compose_project,
                "-f",
                str(compose_path),
                "down",
                "-v",
                "--remove-orphans",
            ],
            cwd=spec.directory,
            timeout=90,
        )
        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "Error ejecutando docker compose down").strip()
            raise PortalError(f"Fallo al detener {lab_id}: {detail}", status_code=500)

        with self._lock:
            state = self._load_state()
            state["active"].pop(lab_id, None)
            self._save_state(state)

        return {"ok": True, "lab_id": lab_id, "output": (res.stdout + "\n" + res.stderr).strip()}

    def verify_flag(self, lab_id: str, candidate_flag: str) -> dict[str, Any]:
        spec = self._get_spec(lab_id)
        cleaned = (candidate_flag or "").strip()
        if not cleaned:
            return {"valid": False, "message": "Ingresa una flag antes de validar."}

        with self._lock:
            state = self._load_state()
            active_meta = state["active"].get(lab_id)
            expected = (
                active_meta.get("flag")
                if active_meta and active_meta.get("flag")
                else spec.manifest.get("default_flag", "")
            )
            valid = bool(expected) and hmac.compare_digest(cleaned, str(expected))
            if valid:
                state["completed"][lab_id] = {
                    "completed_at": datetime.now(timezone.utc).isoformat(),
                    "mode": active_meta.get("mode") if active_meta else "manual",
                }
                self._save_state(state)

        if valid:
            return {"valid": True, "message": "Flag verificada correctamente. Objetivo completado."}
        return {"valid": False, "message": "Flag incorrecta para el despliegue activo."}

    def get_spoiler(self, lab_id: str) -> dict[str, Any]:
        spec = self._get_spec(lab_id)
        with self._lock:
            active_meta = self._load_state()["active"].get(lab_id)
        diff_path = spec.directory / "patch" / "remediation.diff"
        diff_text = diff_path.read_text(encoding="utf-8") if diff_path.exists() else ""
        return {
            "lab_id": lab_id,
            "active_flag": active_meta.get("flag") if active_meta else None,
            "default_flag": spec.manifest.get("default_flag"),
            "hints": spec.manifest.get("hints", []),
            "remediation_summary": spec.manifest.get("remediation_summary", ""),
            "remediation_diff": diff_text,
        }

    def get_logs(self, lab_id: str, tail: int = 80) -> dict[str, Any]:
        spec = self._get_spec(lab_id)
        with self._lock:
            active_meta = self._load_state()["active"].get(lab_id)
        mode = active_meta["mode"] if active_meta else "vulnerable"
        compose_path = self._compose_file(spec, mode)
        res = self.runner(
            [
                "docker",
                "compose",
                "-p",
                spec.compose_project,
                "-f",
                str(compose_path),
                "logs",
                "--no-color",
                f"--tail={int(max(10, min(tail, 300)))}",
            ],
            cwd=spec.directory,
            timeout=15,
        )
        return {
            "lab_id": lab_id,
            "logs": (res.stdout or res.stderr or "Sin registros disponibles.").strip(),
        }
