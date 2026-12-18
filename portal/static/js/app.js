import { apiFetch, copyCommand, isValidPrivateIpv4 } from "./api.js";
import { renderCatalog, renderDetail } from "./render.js";
import { formatElapsed, getSelectedLab, runningLabs, state } from "./state.js";

const els = {
  dockerPill: document.getElementById("docker-pill"),
  progressPill: document.getElementById("progress-pill"),
  netToggleBtn: document.getElementById("net-toggle-btn"),
  netSummaryText: document.getElementById("net-summary-text"),
  netDrawer: document.getElementById("net-drawer"),
  presetLocalBtn: document.getElementById("preset-local-btn"),
  presetLanBtn: document.getElementById("preset-lan-btn"),
  bindIpInput: document.getElementById("bind-ip-input"),
  bindIpError: document.getElementById("bind-ip-error"),
  targetHostInput: document.getElementById("target-host-input"),
  syncHostCheck: document.getElementById("sync-host-check"),
  stopOthersCheck: document.getElementById("stop-others-check"),
  mobileCatalogBar: document.getElementById("mobile-catalog-bar"),
  mobileCurrentLabel: document.getElementById("mobile-current-label"),
  mobileCatalogToggle: document.getElementById("mobile-catalog-toggle"),
  catalogPane: document.getElementById("catalog-pane"),
  bookFilter: document.getElementById("book-filter"),
  searchInput: document.getElementById("search-input"),
  stopAllBtn: document.getElementById("stop-all-btn"),
  refreshBtn: document.getElementById("refresh-btn"),
  labsList: document.getElementById("labs-list"),
  detailPane: document.getElementById("detail-pane"),
  toast: document.getElementById("toast"),
};

let toastTimer = null;
function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.add("is-visible");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.remove("is-visible"), 3400);
}

function filteredLabs() {
  const bookVal = els.bookFilter.value;
  const query = els.searchInput.value.trim().toLowerCase();
  return state.labs.filter((lab) => {
    if (bookVal !== "all" && String(lab.book) !== bookVal) return false;
    if (!query) return true;
    const hay = [
      lab.id,
      lab.number,
      lab.title,
      lab.chapter_name,
      lab.module,
      lab.briefing?.client,
      lab.briefing?.sector,
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(query);
  });
}

function updateNetworkSummary() {
  const ip = els.bindIpInput.value.trim() || "127.0.0.1";
  const host = els.targetHostInput.value.trim() || ip;
  els.netSummaryText.textContent = ip === host ? ip : `${ip} -> ${host}`;
  els.presetLocalBtn.setAttribute("aria-pressed", String(ip === "127.0.0.1"));
  els.presetLanBtn.setAttribute("aria-pressed", String(ip === "192.168.1.50"));
}

function validateBindIpField() {
  const raw = els.bindIpInput.value.trim();
  const valid = isValidPrivateIpv4(raw);
  els.bindIpInput.classList.toggle("is-invalid", !valid);
  if (!valid) {
    els.bindIpError.textContent = "Ingresa una IPv4 privada o 127.0.0.1 (no se permite 0.0.0.0 ni IPs públicas).";
    els.bindIpError.hidden = false;
  } else {
    els.bindIpError.hidden = true;
    els.bindIpError.textContent = "";
  }
  return valid;
}

function captureFocus() {
  const active = document.activeElement;
  if (!active || !active.dataset?.focusKey) return null;
  return {
    key: active.dataset.focusKey,
    selStart: typeof active.selectionStart === "number" ? active.selectionStart : null,
    selEnd: typeof active.selectionEnd === "number" ? active.selectionEnd : null,
  };
}

function restoreFocus(snap) {
  if (!snap) return;
  const target = document.querySelector(`[data-focus-key="${CSS.escape(snap.key)}"]`);
  if (!target) return;
  target.focus({ preventScroll: true });
  if (snap.selStart !== null && typeof target.setSelectionRange === "function") {
    try {
      target.setSelectionRange(snap.selStart, snap.selEnd ?? snap.selStart);
    } catch {
      // Ignore non-text controls
    }
  }
}

function updateTopMetrics() {
  const h = state.health;
  if (state.initialError) {
    els.dockerPill.className = "telemetry-pill is-warn";
    els.dockerPill.innerHTML = `<span class="dot" aria-hidden="true"></span><span>API inaccesible</span>`;
  } else if (h?.docker_available) {
    els.dockerPill.className = "telemetry-pill is-ok";
    els.dockerPill.innerHTML = `<span class="dot" aria-hidden="true"></span><span>Docker ${h.docker_version}</span>`;
  } else if (h) {
    els.dockerPill.className = "telemetry-pill is-warn";
    els.dockerPill.innerHTML = `<span class="dot" aria-hidden="true"></span><span>Docker Offline</span>`;
  }
  const doneCount = state.labs.filter((l) => l.completed).length;
  els.progressPill.textContent = `${doneCount} / ${state.labs.length} completados`;

  const activeCount = runningLabs().length;
  els.stopAllBtn.hidden = activeCount < 2;
  if (activeCount >= 2) {
    els.stopAllBtn.textContent = `Detener activos (${activeCount})`;
  }
}

function renderAll({ preserveFocus = true } = {}) {
  const focusSnap = preserveFocus ? captureFocus() : null;
  updateTopMetrics();

  const filtered = filteredLabs();
  if (!state.selectedId && filtered.length > 0) {
    state.selectedId = filtered[0].id;
  }

  els.labsList.innerHTML = renderCatalog(filtered, state.labs.length);
  const selected = getSelectedLab();
  const isFilteredOut = Boolean(selected && !filtered.some((l) => l.id === selected.id));
  const targetHost = els.targetHostInput.value.trim() || "127.0.0.1";

  els.mobileCurrentLabel.textContent = selected
    ? `Lab ${selected.number}: ${selected.title}`
    : "Catálogo de misiones";
  els.catalogPane.classList.toggle("is-collapsed-mobile", !state.mobileCatalogOpen);
  els.mobileCatalogToggle.setAttribute("aria-expanded", String(state.mobileCatalogOpen));
  els.mobileCatalogToggle.textContent = state.mobileCatalogOpen ? "Ocultar catálogo" : "Cambiar laboratorio";

  els.detailPane.innerHTML = renderDetail(selected, { targetHost, isFilteredOut });
  bindDynamicHandlers(selected);

  if (selected && (state.unlockedPhase3[selected.id] || selected.completed || (selected.deployment?.status === "running" && selected.deployment?.mode === "patched")) && !state.spoilers[selected.id]) {
    loadSpoilerSilent(selected.id);
  }

  restoreFocus(focusSnap);
}

async function loadSpoilerSilent(labId) {
  try {
    state.spoilers[labId] = await apiFetch(`/api/labs/${encodeURIComponent(labId)}/spoiler`);
    renderAll();
  } catch {
    // Non-blocking; error shown if user triggers explicit action
  }
}

function bindDynamicHandlers(selectedLab) {
  document.getElementById("retry-boot-btn")?.addEventListener("click", () => refreshAll());
  document.getElementById("retry-detail-btn")?.addEventListener("click", () => refreshAll());

  document.getElementById("clear-filters-btn")?.addEventListener("click", () => {
    els.bookFilter.value = "all";
    els.searchInput.value = "";
    renderAll({ preserveFocus: false });
  });

  els.labsList.querySelectorAll(".lab-card").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.selectedId = btn.dataset.labId;
      state.mobileCatalogOpen = false;
      renderAll({ preserveFocus: true });
    });
  });

  if (!selectedLab) return;
  const labId = selectedLab.id;

  document.getElementById("deploy-vuln-btn")?.addEventListener("click", () => requestDeploy(labId, "vulnerable"));
  document.getElementById("deploy-patch-btn")?.addEventListener("click", () => requestDeploy(labId, "patched"));
  document.getElementById("stop-lab-btn")?.addEventListener("click", () => {
    state.confirmStop[labId] = true;
    renderAll();
  });

  document.getElementById("confirm-stop-btn")?.addEventListener("click", () => executeStop(labId));
  document.getElementById("cancel-stop-btn")?.addEventListener("click", () => {
    delete state.confirmStop[labId];
    renderAll();
  });

  document.getElementById("confirm-switch-btn")?.addEventListener("click", () => {
    const mode = state.pendingSwitch?.mode || "vulnerable";
    state.pendingSwitch = null;
    executeDeploy(labId, mode);
  });
  document.getElementById("cancel-switch-btn")?.addEventListener("click", () => {
    state.pendingSwitch = null;
    renderAll();
  });

  document.getElementById("dismiss-error-btn")?.addEventListener("click", () => {
    delete state.deployErrors[labId];
    renderAll();
  });

  document.getElementById("logs-btn")?.addEventListener("click", () => fetchLogs(labId, { scroll: true }));
  document.getElementById("refresh-logs-btn")?.addEventListener("click", () => fetchLogs(labId, { scroll: false }));
  document.getElementById("close-logs-btn")?.addEventListener("click", () => {
    delete state.logs[labId];
    renderAll();
  });

  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const ok = await copyCommand(btn.dataset.copy);
      const labelEl = btn.querySelector("span");
      if (ok) {
        if (labelEl) labelEl.textContent = "Copiado";
        showToast(`Copiado: ${btn.dataset.copy}`);
        setTimeout(() => {
          if (labelEl && labelEl.isConnected) labelEl.textContent = "Copiar comando";
        }, 1500);
      } else {
        showToast(`Copia manual requerida: ${btn.dataset.copy}`);
      }
    });
  });

  const flagInput = document.getElementById("flag-input");
  flagInput?.addEventListener("input", () => {
    state.flagDrafts[labId] = flagInput.value;
  });

  document.getElementById("flag-form")?.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const candidate = (state.flagDrafts[labId] ?? flagInput?.value ?? "").trim();
    try {
      const res = await apiFetch(`/api/labs/${encodeURIComponent(labId)}/verify-flag`, {
        method: "POST",
        body: JSON.stringify({ flag: candidate }),
      });
      state.flagFeedback[labId] = res;
      if (res.valid) {
        state.unlockedPhase3[labId] = true;
        showToast("Flag verificada. Fase 3 desbloqueada.");
        await refreshAll();
      } else {
        renderAll();
      }
    } catch (err) {
      state.flagFeedback[labId] = { valid: false, message: err.message };
      renderAll();
    }
  });

  document.getElementById("next-hint-btn")?.addEventListener("click", async () => {
    if (!state.spoilers[labId]) {
      try {
        state.spoilers[labId] = await apiFetch(`/api/labs/${encodeURIComponent(labId)}/spoiler`);
      } catch (err) {
        showToast(err.message);
        return;
      }
    }
    const maxHints = state.spoilers[labId]?.hints?.length || 0;
    state.revealedHints[labId] = Math.min((state.revealedHints[labId] || 0) + 1, maxHints);
    renderAll();
  });

  document.getElementById("toggle-exact-flag-btn")?.addEventListener("click", async () => {
    if (!state.spoilers[labId]) {
      try {
        state.spoilers[labId] = await apiFetch(`/api/labs/${encodeURIComponent(labId)}/spoiler`);
      } catch (err) {
        showToast(err.message);
        return;
      }
    }
    state.revealedExactFlag[labId] = !state.revealedExactFlag[labId];
    renderAll();
  });

  document.getElementById("skip-phase3-btn")?.addEventListener("click", async () => {
    state.unlockedPhase3[labId] = true;
    if (!state.spoilers[labId]) {
      await loadSpoilerSilent(labId);
    } else {
      renderAll();
    }
  });
}

function requestDeploy(labId, mode) {
  if (!validateBindIpField()) {
    if (els.netDrawer.hidden) {
      els.netDrawer.hidden = false;
      els.netToggleBtn.setAttribute("aria-expanded", "true");
    }
    els.bindIpInput.focus();
    return;
  }

  if (els.stopOthersCheck.checked) {
    const others = runningLabs(labId);
    if (others.length > 0) {
      state.pendingSwitch = {
        targetLabId: labId,
        mode,
        otherNames: others.map((l) => `Lab ${l.number} (${l.title})`),
      };
      renderAll();
      return;
    }
  }
  executeDeploy(labId, mode);
}

async function executeDeploy(labId, mode) {
  delete state.confirmStop[labId];
  delete state.deployErrors[labId];
  state.pendingSwitch = null;
  state.busy[labId] = { action: mode, startedAt: Date.now() };
  if (mode === "patched") {
    state.unlockedPhase3[labId] = true;
  }
  renderAll();

  try {
    const res = await apiFetch(`/api/labs/${encodeURIComponent(labId)}/deploy`, {
      method: "POST",
      body: JSON.stringify({
        mode,
        bind_ip: els.bindIpInput.value.trim(),
        stop_others: els.stopOthersCheck.checked,
      }),
    });
    delete state.spoilers[labId];
    delete state.revealedExactFlag[labId];
    showToast(`Lab ${mode} desplegado en ${res.bind_ip}`);
    await refreshAll();
  } catch (err) {
    state.deployErrors[labId] = err.message;
    showToast("Fallo al desplegar. Revisa el detalle en pantalla.");
  } finally {
    delete state.busy[labId];
    renderAll();
  }
}

async function executeStop(labId) {
  delete state.confirmStop[labId];
  delete state.deployErrors[labId];
  state.busy[labId] = { action: "stop", startedAt: Date.now() };
  renderAll();

  try {
    await apiFetch(`/api/labs/${encodeURIComponent(labId)}/stop`, { method: "POST", body: "{}" });
    delete state.spoilers[labId];
    delete state.revealedExactFlag[labId];
    delete state.logs[labId];
    showToast(`Contenedores detenidos y limpiados (${labId})`);
    await refreshAll();
  } catch (err) {
    state.deployErrors[labId] = err.message;
    showToast("Error al detener contenedores.");
  } finally {
    delete state.busy[labId];
    renderAll();
  }
}

async function fetchLogs(labId, { scroll }) {
  state.loadingLogs[labId] = true;
  renderAll();
  try {
    const data = await apiFetch(`/api/labs/${encodeURIComponent(labId)}/logs`);
    state.logs[labId] = data.logs;
  } catch (err) {
    state.deployErrors[labId] = err.message;
  } finally {
    delete state.loadingLogs[labId];
    renderAll();
    if (scroll) {
      document.getElementById("logs-panel")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
  }
}

async function refreshAll() {
  try {
    const [health, labsPayload] = await Promise.all([
      apiFetch("/api/health"),
      apiFetch("/api/labs"),
    ]);
    state.health = health;
    state.labs = labsPayload.labs || [];
    state.initialError = null;
    if (state.loadingInitial && health.default_bind_ip && els.bindIpInput.value === "127.0.0.1") {
      els.bindIpInput.value = health.default_bind_ip;
      if (els.syncHostCheck.checked) {
        els.targetHostInput.value = health.default_bind_ip;
      }
      updateNetworkSummary();
    }
  } catch (err) {
    state.initialError = err.message;
  } finally {
    state.loadingInitial = false;
    renderAll();
  }
}

function wireStaticListeners() {
  els.netToggleBtn.addEventListener("click", () => {
    const nextOpen = els.netDrawer.hidden;
    els.netDrawer.hidden = !nextOpen;
    els.netToggleBtn.setAttribute("aria-expanded", String(nextOpen));
  });

  els.presetLocalBtn.addEventListener("click", () => {
    els.bindIpInput.value = "127.0.0.1";
    if (els.syncHostCheck.checked) els.targetHostInput.value = "127.0.0.1";
    validateBindIpField();
    updateNetworkSummary();
    renderAll();
  });

  els.presetLanBtn.addEventListener("click", () => {
    els.bindIpInput.value = "192.168.1.50";
    if (els.syncHostCheck.checked) els.targetHostInput.value = "192.168.1.50";
    validateBindIpField();
    updateNetworkSummary();
    renderAll();
  });

  els.bindIpInput.addEventListener("input", () => {
    validateBindIpField();
    if (els.syncHostCheck.checked) {
      els.targetHostInput.value = els.bindIpInput.value.trim();
    }
    updateNetworkSummary();
    renderAll();
  });

  els.targetHostInput.addEventListener("input", () => {
    els.syncHostCheck.checked = els.targetHostInput.value.trim() === els.bindIpInput.value.trim();
    updateNetworkSummary();
    renderAll();
  });

  els.syncHostCheck.addEventListener("change", () => {
    if (els.syncHostCheck.checked) {
      els.targetHostInput.value = els.bindIpInput.value.trim();
      updateNetworkSummary();
      renderAll();
    }
  });

  els.mobileCatalogToggle.addEventListener("click", () => {
    state.mobileCatalogOpen = !state.mobileCatalogOpen;
    renderAll({ preserveFocus: false });
  });

  els.bookFilter.addEventListener("change", () => renderAll());
  els.searchInput.addEventListener("input", () => renderAll());
  els.refreshBtn.addEventListener("click", () => refreshAll());

  els.stopAllBtn.addEventListener("click", async () => {
    const active = runningLabs();
    for (const lab of active) {
      await executeStop(lab.id);
    }
  });

  document.addEventListener("keydown", (ev) => {
    const tag = document.activeElement?.tagName;
    const inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if (ev.key === "/" && !inInput) {
      ev.preventDefault();
      state.mobileCatalogOpen = true;
      renderAll({ preserveFocus: false });
      els.searchInput.focus();
      return;
    }
    if (ev.key === "Escape") {
      if (!els.netDrawer.hidden) {
        els.netDrawer.hidden = true;
        els.netToggleBtn.setAttribute("aria-expanded", "false");
        els.netToggleBtn.focus();
        return;
      }
      if (inInput && document.activeElement === els.searchInput && els.searchInput.value) {
        els.searchInput.value = "";
        renderAll();
      }
    }
    if ((ev.key === "ArrowDown" || ev.key === "ArrowUp") && els.labsList.contains(document.activeElement)) {
      const cards = Array.from(els.labsList.querySelectorAll(".lab-card"));
      const idx = cards.indexOf(document.activeElement);
      if (idx !== -1) {
        ev.preventDefault();
        const nextIdx = ev.key === "ArrowDown" ? Math.min(idx + 1, cards.length - 1) : Math.max(idx - 1, 0);
        cards[nextIdx].focus();
      }
    }
  });
}

// Live timer tick updates busy button or uptime text in place without re-rendering inputs
setInterval(() => {
  const selected = getSelectedLab();
  if (!selected) return;
  const busy = state.busy[selected.id];
  if (busy) {
    const statusEl = document.getElementById("live-status-text");
    if (statusEl) {
      const label =
        busy.action === "patched"
          ? "Construyendo parcheado"
          : busy.action === "stop"
            ? "Deteniendo contenedores"
            : "Construyendo vulnerable";
      statusEl.textContent = `${label}… ${formatElapsed(busy.startedAt)}`;
    }
  }
}, 1000);

wireStaticListeners();
updateNetworkSummary();
renderAll({ preserveFocus: false });
refreshAll();
