# Lab 82 — Endurecimiento del Plano Kubernetes

**Capítulo:** XVII (*Infraestructura Nativa de Nube (Phuyu)*)  
**Cliente ficticio:** Kuntur K8sAdmission · **Puerto:** `8082/tcp`

El webhook de admisión admite manifiestos con contenedores privilegiados, montaje automático de tokens de cuenta de servicio y vinculación de cluster-admin sobre la cuenta default.

## Uso

```bash
LAB_BIND_IP=127.0.0.1 docker compose up -d --build
LAB_BIND_IP=127.0.0.1 docker compose -f docker-compose.patched.yml up -d --build
docker compose down -v --remove-orphans
python3 verify/test_lab.py
```

**Remediación:** Aplicar el perfil PodSecurity restricted (run_as_non_root=True, allow_privilege_escalation=False, capabilities_drop=["ALL"], seccomp_profile="RuntimeDefault", privileged=False), desactivar el montaje automático de tokens y rechazar con HTTP 403 tanto default ServiceAccount como vinculaciones RBAC amplias o a nivel de clúster.
