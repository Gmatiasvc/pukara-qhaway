import { esc, formatInlineCode } from "./api.js";
import { formatElapsed, state } from "./state.js";

const ICONS = {
  check: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6L9 17l-5-5"/></svg>`,
  lock: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  copy: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`,
  play: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="6 3 20 12 6 21 6 3"/></svg>`,
  shield: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  stop: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="1"/></svg>`,
  terminal: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`,
};

function renderStateTag(lab) {
  const busy = state.busy[lab.id];
  if (busy) {
    return `<span class="state-tag is-vuln">Ejecutando</span>`;
  }
  const st = lab.deployment?.status;
  const mode = lab.deployment?.mode;
  if (st === "running") {
    return mode === "patched"
      ? `<span class="state-tag is-patch">Parcheado</span>`
      : `<span class="state-tag is-vuln">Vulnerable</span>`;
  }
  if (st === "docker_offline") {
    return `<span class="state-tag is-idle">Offline</span>`;
  }
  return `<span class="state-tag is-idle">Detenido</span>`;
}

export function buildScopeEndpoint(item, host) {
  if (item.scheme === "http" || item.scheme === "https") {
    return `${item.scheme}://${host}:${item.port}${item.path || "/"}`;
  }
  return `${host}:${item.port}`;
}

export function buildScopeCommand(item, host) {
  if (item.scheme === "tcp") {
    return `nc ${host} ${item.port}`;
  }
  const url = buildScopeEndpoint(item, host);
  if (String(item.notes || "").includes("portal.pukara.local")) {
    return `curl -i -H "Host: portal.pukara.local" ${url}`;
  }
  return `curl -i ${url}`;
}

export function renderDiffLines(diffText) {
  if (!diffText) return "Sin parche diff disponible.";
  return diffText
    .split("\n")
    .map((line) => {
      if (line.startsWith("+") && !line.startsWith("+++")) {
        return `<span class="diff-add">${esc(line)}</span>`;
      }
      if (line.startsWith("-") && !line.startsWith("---")) {
        return `<span class="diff-del">${esc(line)}</span>`;
      }
      if (line.startsWith("@@")) {
        return `<span class="diff-hunk">${esc(line)}</span>`;
      }
      return esc(line);
    })
    .join("\n");
}

export function renderCatalog(labsFiltered, totalLabs) {
  if (state.loadingInitial) {
    return `
      <div class="skeleton-card" aria-hidden="true"></div>
      <div class="skeleton-card" aria-hidden="true"></div>
    `;
  }

  if (state.initialError) {
    return `
      <div class="empty-state">
        <div class="inline-banner is-error" role="alert">
          <strong>Error conectando con el servidor</strong>
          <span>${esc(state.initialError)}</span>
        </div>
        <button id="retry-boot-btn" class="btn btn-sm" type="button">Reintentar conexión</button>
      </div>
    `;
  }

  if (totalLabs === 0) {
    return `<div class="empty-state">No hay manifiestos <code>lab.json</code> en <code>labs/</code>.</div>`;
  }

  if (labsFiltered.length === 0) {
    return `
      <div class="empty-state">
        <span>Ningún laboratorio coincide con el filtro actual.</span>
        <button id="clear-filters-btn" class="btn btn-sm" type="button">Limpiar filtros</button>
      </div>
    `;
  }

  const groups = new Map();
  for (const lab of labsFiltered) {
    const key = `Tomo ${lab.book} · Cap. ${lab.chapter} — ${lab.chapter_name}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(lab);
  }

  let html = "";
  for (const [groupLabel, items] of groups.entries()) {
    html += `
      <details class="chapter-group" open>
        <summary class="chapter-summary">
          <span>${esc(groupLabel)}</span>
          <span class="tabular">${items.length}</span>
        </summary>
        <div class="chapter-items">
          ${items
            .map((lab) => {
              const selected = lab.id === state.selectedId;
              const solvedMark = lab.completed
                ? `<span class="solved-icon" title="Completado">${ICONS.check}</span>`
                : "";
              return `
                <button
                  class="lab-card ${selected ? "is-selected" : ""}"
                  type="button"
                  data-lab-id="${esc(lab.id)}"
                  data-focus-key="card:${esc(lab.id)}"
                  aria-current="${selected ? "true" : "false"}"
                >
                  <div class="lab-card-meta">
                    <span class="lab-code tabular">LAB ${esc(lab.number)} ${solvedMark}</span>
                    ${renderStateTag(lab)}
                  </div>
                  <div class="lab-card-title">${esc(lab.title)}</div>
                  <div class="lab-card-sub">${esc(lab.briefing?.client || "")} · ${esc((lab.stack || []).slice(0, 2).join(" / "))}</div>
                </button>
              `;
            })
            .join("")}
        </div>
      </details>
    `;
  }
  return html;
}

export function renderDetail(lab, { targetHost, isFilteredOut }) {
  if (state.loadingInitial) {
    return `<div class="phase-panel"><div class="empty-state">Cargando catálogo y estado de Docker…</div></div>`;
  }

  if (state.initialError) {
    return `
      <div class="phase-panel">
        <div class="inline-banner is-error" role="alert">
          <strong>No se pudo inicializar el Control Plane</strong>
          <span>${esc(state.initialError)}</span>
        </div>
        <div>
          <button id="retry-detail-btn" class="btn btn-sm" type="button">Reintentar</button>
        </div>
      </div>
    `;
  }

  if (!lab) {
    return `
      <div class="phase-panel">
        <div class="empty-state">
          <strong>Operación de tres fases</strong>
          <span>1. Despliega el entorno vulnerable · 2. Audita el objetivo y valida la flag · 3. Inspecciona la remediación y verifica el parche.</span>
        </div>
      </div>
    `;
  }

  const busy = state.busy[lab.id];
  const isBusy = Boolean(busy);
  const dep = lab.deployment || {};
  const isRunning = dep.status === "running";
  const isPatchedRunning = isRunning && dep.mode === "patched";
  const phase3Unlocked = Boolean(
    state.unlockedPhase3[lab.id] || lab.completed || isPatchedRunning,
  );
  const scope = lab.briefing?.scope || [];
  const spoiler = state.spoilers[lab.id];
  const revealedHintCount = state.revealedHints[lab.id] || 0;
  const totalHints = Math.max(lab.hints_count || 0, spoiler?.hints?.length || 0);
  const draftFlag = state.flagDrafts[lab.id] ?? "";
  const feedback = state.flagFeedback[lab.id];
  const deployError = state.deployErrors[lab.id];
  const confirmStop = Boolean(state.confirmStop[lab.id]);
  const pendingSwitch =
    state.pendingSwitch && state.pendingSwitch.targetLabId === lab.id
      ? state.pendingSwitch
      : null;

  let statusPillClass = "telemetry-pill";
  let statusPillText = "Detenido";
  if (busy) {
    statusPillClass = "telemetry-pill is-build";
    const actionLabel =
      busy.action === "patched"
        ? "Construyendo parcheado"
        : busy.action === "stop"
          ? "Deteniendo contenedores"
          : "Construyendo vulnerable";
    statusPillText = `${actionLabel}… ${formatElapsed(busy.startedAt)}`;
  } else if (isRunning) {
    statusPillClass = isPatchedRunning ? "telemetry-pill is-patch" : "telemetry-pill is-warn";
    const up = dep.started_at ? ` · ${formatElapsed(dep.started_at)}` : "";
    statusPillText = `${isPatchedRunning ? "Parcheado activo" : "Vulnerable activo"} (${dep.bind_ip || targetHost}${up})`;
  }

  const servicesHtml = (dep.services || []).length
    ? dep.services
        .map((s) => {
          const ok = s.state === "running";
          return `<span class="telemetry-pill ${ok ? "is-ok" : "is-warn"}"><span class="dot" aria-hidden="true"></span>${esc(s.name)}: ${esc(s.state)}</span>`;
        })
        .join("")
    : `<span class="kv-label" style="margin:0;">Sin contenedores en ejecución</span>`;

  const step1Done = isRunning;
  const step2Done = Boolean(lab.completed);
  const step3Done = isPatchedRunning;

  const switchBannerHtml = pendingSwitch
    ? `
      <div class="inline-banner is-warn" role="alert">
        <div>
          <strong>Se detendrá el laboratorio activo:</strong> ${esc(pendingSwitch.otherNames.join(", "))} antes de desplegar este entorno.
        </div>
        <div class="actions-row">
          <button id="confirm-switch-btn" class="btn btn-vuln btn-sm" type="button" data-focus-key="confirm-switch">Confirmar reemplazo</button>
          <button id="cancel-switch-btn" class="btn btn-sm" type="button">Cancelar</button>
        </div>
      </div>
    `
    : "";

  const stopConfirmHtml = confirmStop
    ? `
      <div class="inline-banner is-warn" role="alert">
        <div><strong>¿Detener contenedores y eliminar volúmenes de Lab ${esc(lab.number)}?</strong></div>
        <div class="actions-row">
          <button id="confirm-stop-btn" class="btn btn-warn btn-sm" type="button" data-focus-key="confirm-stop">Sí, detener y limpiar</button>
          <button id="cancel-stop-btn" class="btn btn-sm" type="button">Cancelar</button>
        </div>
      </div>
    `
    : "";

  const errorBannerHtml = deployError
    ? `
      <div class="inline-banner is-error" role="alert">
        <div class="panel-head">
          <strong>Error operativo en Docker / API</strong>
          <button id="dismiss-error-btn" class="btn btn-sm" type="button">Ocultar</button>
        </div>
        <pre class="code-well" tabindex="0">${esc(deployError)}</pre>
      </div>
    `
    : "";

  const scopeRowsHtml = scope
    .map((item, idx) => {
      const endpoint = buildScopeEndpoint(item, targetHost);
      const cmd = buildScopeCommand(item, targetHost);
      const endpointHtml =
        item.scheme === "http" || item.scheme === "https"
          ? `<a href="${esc(endpoint)}" target="_blank" rel="noopener noreferrer">${esc(endpoint)}</a>`
          : `<span>${esc(endpoint)}</span>`;
      return `
        <tr>
          <td>
            <div><strong>${esc(item.label)}</strong></div>
            <div class="lab-card-sub">${formatInlineCode(item.notes || "")}</div>
          </td>
          <td class="scope-endpoint">${endpointHtml}</td>
          <td>
            <button
              class="btn btn-sm copy-btn"
              type="button"
              data-copy="${esc(cmd)}"
              data-copy-idx="${idx}"
              data-focus-key="copy:${idx}"
            >${ICONS.copy} <span>Copiar comando</span></button>
          </td>
        </tr>
      `;
    })
    .join("");

  let hintsPanelHtml = "";
  if (totalHints > 0) {
    const visibleHints = (spoiler?.hints || []).slice(0, revealedHintCount);
    const exactFlag = spoiler?.active_flag || spoiler?.default_flag || "";
    const exactShown = Boolean(state.revealedExactFlag[lab.id]);

    hintsPanelHtml = `
      <div class="hint-box">
        <div class="panel-head">
          <strong>Asistencia controlada</strong>
          <div class="actions-row">
            ${
              revealedHintCount < totalHints
                ? `<button id="next-hint-btn" class="btn btn-sm" type="button" data-focus-key="next-hint">Mostrar pista ${revealedHintCount + 1} de ${totalHints}</button>`
                : `<span class="telemetry-pill is-ok">Todas las pistas visibles (${totalHints})</span>`
            }
            <button id="toggle-exact-flag-btn" class="btn btn-warn btn-sm" type="button" data-focus-key="toggle-exact-flag">
              ${exactShown ? "Ocultar flag exacta" : "Ver flag exacta"}
            </button>
          </div>
        </div>
        ${
          visibleHints.length > 0
            ? `<ol class="hint-list">${visibleHints.map((h) => `<li>${formatInlineCode(h)}</li>`).join("")}</ol>`
            : `<div class="lab-card-sub">Las pistas y la flag exacta permanecen ocultas hasta que decidas consultarlas.</div>`
        }
        ${
          exactShown && exactFlag
            ? `<div><span class="kv-label" style="margin-right:0.4rem;">Flag objetivo:</span><code>${esc(exactFlag)}</code></div>`
            : ""
        }
      </div>
    `;
  }

  let phase3BodyHtml = "";
  if (!phase3Unlocked) {
    phase3BodyHtml = `
      <div class="inline-banner">
        <div class="panel-head">
          <div style="display:flex;align-items:center;gap:0.5rem;">
            ${ICONS.lock}
            <strong>Fase defensiva bloqueada para evitar spoilers</strong>
          </div>
          <button id="skip-phase3-btn" class="btn btn-sm" type="button" data-focus-key="skip-phase3">
            Saltar a remediación
          </button>
        </div>
        <span class="lab-card-sub">Captura y valida la flag en la Fase 2 para desbloquear el despliegue parcheado y el diff arquitectónico, o desbloquéala manualmente.</span>
      </div>
    `;
  } else {
    const patchBtnLabel =
      busy?.action === "patched"
        ? `Desplegando Parcheado… (${formatElapsed(busy.startedAt)})`
        : "Deploy Parcheado";
    phase3BodyHtml = `
      <div class="actions-row">
        ${
          lab.has_patched_mode
            ? `<button id="deploy-patch-btn" class="btn btn-patch ${busy?.action === "patched" ? "is-busy" : ""}" type="button" data-focus-key="deploy-patch" ${isBusy ? "disabled" : ""}>${ICONS.shield} <span>${esc(patchBtnLabel)}</span></button>`
            : ""
        }
      </div>
      ${
        spoiler
          ? `
            <div class="kv-value"><strong>Resumen defensivo:</strong> ${formatInlineCode(spoiler.remediation_summary)}</div>
            <pre class="code-well" tabindex="0" aria-label="Diff de remediación">${renderDiffLines(spoiler.remediation_diff)}</pre>
          `
          : `<div class="lab-card-sub">Cargando detalle de remediación…</div>`
      }
    `;
  }

  const logsPanelHtml =
    state.logs[lab.id] !== undefined
      ? `
        <section id="logs-panel" class="phase-panel" aria-label="Registros de contenedores">
          <div class="panel-head">
            <h3>Registros en vivo (<code>docker compose logs</code>)</h3>
            <div class="actions-row">
              <button id="refresh-logs-btn" class="btn btn-sm" type="button" ${state.loadingLogs[lab.id] ? "disabled" : ""}>Actualizar logs</button>
              <button id="close-logs-btn" class="btn btn-sm" type="button">Cerrar</button>
            </div>
          </div>
          <pre class="code-well" tabindex="0">${esc(state.logs[lab.id])}</pre>
        </section>
      `
      : "";

  const vulnBtnLabel =
    busy?.action === "vulnerable"
      ? `Desplegando Vulnerable… (${formatElapsed(busy.startedAt)})`
      : "Deploy Vulnerable";
  const stopBtnLabel =
    busy?.action === "stop"
      ? `Deteniendo… (${formatElapsed(busy.startedAt)})`
      : "Detener y Limpiar";
  const logsBtnLabel = state.loadingLogs[lab.id] ? "Leyendo logs…" : "Ver Logs";

  return `
    ${
      isFilteredOut
        ? `<div class="inline-banner is-warn"><span>Este laboratorio está fuera del filtro actual del catálogo, pero sigue seleccionado.</span></div>`
        : ""
    }

    <section class="telemetry-strip" aria-label="Telemetría del objetivo">
      <div class="telemetry-top">
        <div>
          <h2 class="mission-title">Lab ${esc(lab.number)}: ${esc(lab.title)}</h2>
          <p class="mission-subtitle">Tomo ${esc(lab.book)} · Capítulo ${esc(lab.chapter)} — ${esc(lab.chapter_name)}</p>
        </div>
        <div class="${statusPillClass}">
          <span class="dot" aria-hidden="true"></span>
          <span id="live-status-text" class="tabular">${esc(statusPillText)}</span>
        </div>
      </div>

      <div class="chip-row">
        <span class="chip">Dificultad: ${esc(lab.difficulty)}</span>
        ${lab.estimated_minutes ? `<span class="chip tabular">~${esc(lab.estimated_minutes)} min</span>` : ""}
        <span class="chip tabular">Puertos: ${esc(scope.map((s) => s.port).join(", "))}</span>
        ${(lab.stack || []).map((st) => `<span class="chip">${esc(st)}</span>`).join("")}
      </div>

      <div class="telemetry-readout">
        <div class="service-dots">${servicesHtml}</div>
        ${lab.completed ? `<span class="telemetry-pill is-ok">${ICONS.check} Flag validada</span>` : ""}
      </div>
    </section>

    <div class="phase-stepper" aria-label="Progreso de fases">
      <div class="phase-step ${step1Done ? "is-done" : "is-active"}">
        <span class="phase-num">01</span><span>Desplegar entorno</span>
      </div>
      <div class="phase-step ${step2Done ? "is-done" : step1Done ? "is-active" : ""}">
        <span class="phase-num">02</span><span>Explotar y validar</span>
      </div>
      <div class="phase-step ${step3Done ? "is-done" : phase3Unlocked ? "is-active" : ""}">
        <span class="phase-num">03</span><span>Parche y diff</span>
      </div>
    </div>

    <section class="phase-panel" aria-label="Fase 1: Despliegue y ciclo de vida">
      <div class="panel-head">
        <h3>Fase 1 · Despliegue del Objetivo</h3>
        <span class="kv-label" style="margin:0;">Bind objetivo: <code>${esc(dep.bind_ip || targetHost)}</code></span>
      </div>

      <div class="actions-row">
        <button
          id="deploy-vuln-btn"
          class="btn btn-vuln ${busy?.action === "vulnerable" ? "is-busy" : ""}"
          type="button"
          data-focus-key="deploy-vuln"
          ${isBusy ? "disabled" : ""}
        >${ICONS.play} <span>${esc(vulnBtnLabel)}</span></button>

        <button
          id="stop-lab-btn"
          class="btn ${busy?.action === "stop" ? "is-busy" : ""}"
          type="button"
          data-focus-key="stop-lab"
          ${!isRunning || isBusy ? "disabled" : ""}
        >${ICONS.stop} <span>${esc(stopBtnLabel)}</span></button>

        <button
          id="logs-btn"
          class="btn"
          type="button"
          data-focus-key="logs"
          ${!isRunning || isBusy || state.loadingLogs[lab.id] ? "disabled" : ""}
        >${ICONS.terminal} <span>${esc(logsBtnLabel)}</span></button>
      </div>

      ${switchBannerHtml}
      ${stopConfirmHtml}
      ${errorBannerHtml}
    </section>

    <section class="phase-panel" aria-label="Fase 2: Briefing Red Team y validación de flag">
      <div class="panel-head">
        <h3>Fase 2 · Briefing Red Team Ops y Validación</h3>
        <span class="chip">Formato: ${esc(lab.flag_format)}</span>
      </div>

      <div class="dossier-grid">
        <div>
          <div class="kv-label">Empresa Objetivo</div>
          <div class="kv-value">${esc(lab.briefing?.client)} (${esc(lab.briefing?.sector)})</div>
        </div>
        <div>
          <div class="kv-label">Credenciales Iniciales</div>
          <div class="kv-value">${formatInlineCode(lab.briefing?.credentials)}</div>
        </div>
        <div>
          <div class="kv-label">Ubicación de la Flag</div>
          <div class="kv-value">${formatInlineCode(lab.flag_location)}</div>
        </div>
      </div>

      <div>
        <div class="kv-label">Contexto del Encargo</div>
        <div class="kv-value">${formatInlineCode(lab.briefing?.context)}</div>
      </div>

      <div>
        <div class="kv-label">Objetivo de Explotación</div>
        <div class="kv-value"><strong>${formatInlineCode(lab.briefing?.objective)}</strong></div>
      </div>

      <div>
        <div class="kv-label">Superficie en Alcance</div>
        <div class="scope-table-wrap">
          <table class="scope-table">
            <thead>
              <tr>
                <th>Servicio</th>
                <th>Endpoint en alcance</th>
                <th>Acción</th>
              </tr>
            </thead>
            <tbody>${scopeRowsHtml}</tbody>
          </table>
        </div>
      </div>

      <form id="flag-form" class="flag-form">
        <label class="sr-only" for="flag-input">Flag capturada</label>
        <input
          id="flag-input"
          class="input input-mono"
          type="text"
          value="${esc(draftFlag)}"
          placeholder="Ingresa la flag capturada (ej. PQ{...})"
          autocomplete="off"
          spellcheck="false"
          data-focus-key="flag-input"
        />
        <button class="btn btn-ok" type="submit" data-focus-key="submit-flag">Validar Flag</button>
      </form>

      <div id="flag-feedback" role="status" aria-live="polite">
        ${
          feedback
            ? `<div class="inline-banner ${feedback.valid ? "is-ok" : "is-error"}"><span>${esc(feedback.message)}</span></div>`
            : ""
        }
      </div>

      ${hintsPanelHtml}
    </section>

    <section class="phase-panel ${phase3Unlocked ? "" : "phase-panel-locked"}" aria-label="Fase 3: Remediación y verificación del parche">
      <div class="panel-head">
        <h3>Fase 3 · Remediación y Verificación Defensiva</h3>
        ${phase3Unlocked ? `<span class="telemetry-pill is-patch">Desbloqueada</span>` : `<span class="telemetry-pill">Bloqueada</span>`}
      </div>
      ${phase3BodyHtml}
    </section>

    ${logsPanelHtml}
  `;
}
