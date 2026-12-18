export const state = {
  labs: [],
  health: null,
  loadingInitial: true,
  initialError: null,
  selectedId: null,
  mobileCatalogOpen: false,
  busy: {},
  confirmStop: {},
  pendingSwitch: null,
  deployErrors: {},
  flagDrafts: {},
  flagFeedback: {},
  revealedHints: {},
  spoilers: {},
  unlockedPhase3: {},
  revealedExactFlag: {},
  logs: {},
  loadingLogs: {},
};

export function getSelectedLab() {
  return state.labs.find((l) => l.id === state.selectedId) || null;
}

export function runningLabs(excludeId = null) {
  return state.labs.filter(
    (l) => l.id !== excludeId && l.deployment?.status === "running",
  );
}

export function formatElapsed(startedAt) {
  if (!startedAt) return "";
  const ms = typeof startedAt === "number" ? Date.now() - startedAt : Date.now() - Date.parse(startedAt);
  if (!Number.isFinite(ms) || ms < 0) return "";
  const sec = Math.floor(ms / 1000);
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `${m}m ${String(s).padStart(2, "0")}s`;
}
