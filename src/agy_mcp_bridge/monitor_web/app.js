/* AGY MCP Bridge 本地监控上位机前端逻辑（纯进程内 pywebview js_api 桥接，零网络端口） */

(() => {
  "use strict";

  const THEME_STORAGE_KEY = "agy_monitor_theme";
  const SPLIT_STORAGE_KEY = "agy_monitor_split_ratio";
  const VISIBILITY_STORAGE_KEY = "agy_monitor_panel_visibility";
  const DRAWER_WIDTH_STORAGE_KEY = "agy_monitor_drawer_width";
  const DETAIL_VIEW_STORAGE_KEY = "agy_monitor_detail_view";
  const NOTIFY_PREFS_STORAGE_KEY = "agy_monitor_notification_prefs";

  const VALID_NOTIFY_MODES = ["all", "alerts_only", "off"];
  const NOTIFY_MODE_LABELS = {
    all: "通知：全部",
    alerts_only: "通知：仅告警",
    off: "通知：关闭",
  };
  const NOTIFY_MODE_SHORT = {
    all: "全部",
    alerts_only: "仅告警",
    off: "关闭",
  };
  const SVG_BELL_ON =
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M12 6a4 4 0 1 0-8 0c0 3.2-1.3 4.5-2 5h12c-.7-.5-2-1.8-2-5Z"/>' +
    '<path d="M6.7 13a1.5 1.5 0 0 0 2.6 0"/></svg>';
  const SVG_BELL_OFF =
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M5.7 2.8A4 4 0 0 1 12 6c0 1.8.4 3 .9 3.8"/>' +
    '<path d="M4.2 6c0 3-1.2 4.3-2.2 5h8.8"/>' +
    '<path d="M6.7 13a1.5 1.5 0 0 0 2.6 0"/>' +
    '<path d="M2 2l12 12"/></svg>';
  const SVG_SOUND_ON =
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M2.5 6.2H5l3.3-2.7v9L5 9.8H2.5a.5.5 0 0 1-.5-.5V6.7a.5.5 0 0 1 .5-.5Z"/>' +
    '<path d="M10.8 5.6a3.4 3.4 0 0 1 0 4.8"/>' +
    '<path d="M12.7 3.8a6 6 0 0 1 0 8.4"/></svg>';
  const SVG_SOUND_OFF =
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">' +
    '<path d="M2.5 6.2H5l3.3-2.7v9L5 9.8H2.5a.5.5 0 0 1-.5-.5V6.7a.5.5 0 0 1 .5-.5Z"/>' +
    '<path d="M11 6l3 4"/>' +
    '<path d="M14 6l-3 4"/></svg>';

  const DEFAULT_SPLIT_RATIO = 56;
  const DEFAULT_DRAWER_WIDTH_PCT = 44;

  function parsePopoutHash() {
    const raw = (window.location.hash || "").replace(/^#/, "");
    if (!raw) return { panel: "", taskId: "" };
    const params = new URLSearchParams(raw);
    const panel = (params.get("panel") || "").trim().toLowerCase();
    const taskId = (params.get("task_id") || "").trim();
    if (panel === "tasks" || panel === "logs" || panel === "detail") {
      return { panel, taskId };
    }
    return { panel: "", taskId: "" };
  }

  const popoutMeta = parsePopoutHash();

  const state = {
    popoutPanel: popoutMeta.panel,
    popoutTaskId: popoutMeta.taskId,
    themeChoice: "system",
    funnelOn: false,
    actionBusy: false,
    usageBusy: false,
    statusBusy: false,
    logsBusy: false,
    detailBusy: false,
    dockBusy: false,
    showTasksPane: true,
    showLogsPane: true,
    notifyMode: "all",
    notifyMuted: false,
    splitRatio: DEFAULT_SPLIT_RATIO,
    drawerWidthPct: DEFAULT_DRAWER_WIDTH_PCT,
    detailViewMode: "pretty",
    popouts: new Set(),
    tasks: [],
    tasksById: new Map(),
    selectedTaskId: popoutMeta.panel === "detail" ? popoutMeta.taskId : null,
    currentDetailTask: null,
    statusFilter: "all",
    taskQuery: "",
    quotaItems: [],
    quotaOk: false,
    quotaSummary: "正在查询 Antigravity 配额…",
    quotaUpdatedAt: "",
    activeLogTab: "server",
    logFilter: "",
    logLines: 200,
    autoScroll: true,
    rawLogs: { server: "", security: "", restart: "" },
    lastRenderedLogKey: "",
    lastRenderedLogText: "",
    modalResolve: null,
    toastTimer: null,
  };

  // DOM 缓存
  const el = {};

  function cacheDom() {
    const ids = [
      "headerSubtitle",
      "policyBar",
      "policyIcon",
      "policyMessage",
      "policyPills",
      "localDot",
      "localEndpoint",
      "localValue",
      "localSub",
      "funnelDot",
      "funnelHost",
      "funnelValue",
      "funnelSub",
      "quotaDot",
      "quotaUpdatedAt",
      "quotaBody",
      "btnRefreshAll",
      "btnRefreshUsage",
      "btnOpenProject",
      "btnRestartBridge",
      "btnStopBridge",
      "btnToggleFunnel",
      "btnToggleTasksPane",
      "btnToggleLogsPane",
      "btnNotifyMode",
      "notifyModeIcon",
      "notifyModeLabel",
      "btnNotifyMute",
      "notifyMuteIcon",
      "notifyMuteLabel",
      "feedbackSpinner",
      "feedbackText",
      "splitWorkspace",
      "paneTop",
      "paneBottom",
      "workspaceSplitter",
      "workspaceEmptyState",
      "emptyStateTitle",
      "emptyStateDesc",
      "btnRestorePanels",
      "btnDockAllPopouts",
      "taskContentWrap",
      "taskCountLabel",
      "taskFilterGroup",
      "cntAll",
      "cntActive",
      "cntCompleted",
      "cntFailed",
      "taskSearchInput",
      "btnClearTaskSearch",
      "btnPopoutTasks",
      "btnDockTasks",
      "btnCloseTasksPane",
      "btnCloseLogsPane",
      "taskTableBody",
      "taskDetailDrawer",
      "drawerResizer",
      "detailStatusBadge",
      "detailTaskId",
      "detailMetaLine",
      "detailViewToggle",
      "btnPopoutDetail",
      "btnDockDetail",
      "detailPrettyContent",
      "detailTextContent",
      "btnCloseDetail",
      "btnCopyDetail",
      "btnCopyPrompt",
      "btnCopyResponse",
      "btnCopyConvId",
      "btnOpenWorkspace",
      "btnKillTask",
      "logTabGroup",
      "securityStatsText",
      "logFilterInput",
      "btnClearLogFilter",
      "logLinesSelect",
      "autoScrollToggle",
      "btnCopyLog",
      "btnOpenLogFile",
      "btnPopoutLogs",
      "btnDockLogs",
      "logViewport",
      "confirmModal",
      "modalBadge",
      "modalTitle",
      "modalMessage",
      "btnModalCancel",
      "btnModalConfirm",
      "toast",
    ];
    for (const id of ids) {
      el[id] = document.getElementById(id);
    }
  }

  function getApi() {
    return window.pywebview && window.pywebview.api ? window.pywebview.api : null;
  }

  function safeStorageGet(key, fallback) {
    try {
      const val = window.localStorage.getItem(key);
      return val !== null ? val : fallback;
    } catch (_err) {
      return fallback;
    }
  }

  function safeStorageSet(key, value) {
    try {
      window.localStorage.setItem(key, String(value));
    } catch (_err) {
      // 忽略受限存储异常
    }
  }

  function escapeHtml(text) {
    return String(text ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function setFeedback(text, spinning = false) {
    if (!el.feedbackText) return;
    el.feedbackText.textContent = text;
    if (el.feedbackSpinner) {
      el.feedbackSpinner.classList.toggle("hidden", !spinning);
    }
  }

  function showToast(text) {
    if (!text || !el.toast) return;
    el.toast.textContent = text;
    el.toast.classList.remove("hidden");
    if (state.toastTimer) {
      clearTimeout(state.toastTimer);
    }
    state.toastTimer = setTimeout(() => {
      el.toast.classList.add("hidden");
    }, 2400);
  }

  /* ========================================================================
     主题切换与 Windows 11 DWM 标题栏深浅色同步
     ======================================================================== */

  const darkMedia = window.matchMedia("(prefers-color-scheme: dark)");

  function computeEffectiveDark(choice) {
    if (choice === "dark") return true;
    if (choice === "light") return false;
    return Boolean(darkMedia.matches);
  }

  function syncNativeTitlebarTheme() {
    const api = getApi();
    if (!api || typeof api.set_titlebar_theme !== "function") return;
    const isDark = computeEffectiveDark(state.themeChoice);
    api.set_titlebar_theme(isDark).catch(() => {});
  }

  function applyTheme(choice, persist = true) {
    const valid = choice === "light" || choice === "dark" ? choice : "system";
    state.themeChoice = valid;
    document.documentElement.setAttribute("data-theme", valid);
    if (persist) {
      safeStorageSet(THEME_STORAGE_KEY, valid);
    }
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.classList.toggle("active", btn.getAttribute("data-theme-choice") === valid);
    });
    syncNativeTitlebarTheme();
  }

  function initTheme() {
    const saved = safeStorageGet(THEME_STORAGE_KEY, "system");
    applyTheme(saved, false);
    document.querySelectorAll("[data-theme-choice]").forEach((btn) => {
      btn.addEventListener("click", () => {
        applyTheme(btn.getAttribute("data-theme-choice"), true);
      });
    });
    if (typeof darkMedia.addEventListener === "function") {
      darkMedia.addEventListener("change", () => {
        if (state.themeChoice === "system") {
          syncNativeTitlebarTheme();
        }
      });
    }
    // 跨窗口同步主题与详情视图偏好
    window.addEventListener("storage", (evt) => {
      if (evt.key === THEME_STORAGE_KEY && evt.newValue) {
        applyTheme(evt.newValue, false);
      } else if (evt.key === DETAIL_VIEW_STORAGE_KEY && evt.newValue) {
        applyDetailViewMode(evt.newValue, false);
      }
    });
  }

  /* ========================================================================
     页内精致确认弹窗（严禁原生 confirm）
     ======================================================================== */

  function openConfirmModal({ title, message, confirmText = "确认执行", tone = "danger" }) {
    return new Promise((resolve) => {
      state.modalResolve = resolve;
      el.modalTitle.textContent = title;
      el.modalMessage.textContent = message;
      el.btnModalConfirm.textContent = confirmText;
      el.modalBadge.classList.toggle("warn", tone === "warn");
      el.btnModalConfirm.classList.toggle("btn-danger", tone !== "warn");
      el.btnModalConfirm.classList.toggle("btn-primary", tone === "warn");
      el.confirmModal.classList.remove("hidden");
      el.btnModalCancel.focus();
    });
  }

  function closeConfirmModal(confirmed) {
    el.confirmModal.classList.add("hidden");
    const resolver = state.modalResolve;
    state.modalResolve = null;
    if (resolver) resolver(Boolean(confirmed));
  }

  /* ========================================================================
     剪贴板复制（优先 Python 侧可靠写入，兜底浏览器 Clipboard）
     ======================================================================== */

  async function copyContent(content, label) {
    const str = String(content ?? "");
    if (!str) {
      setFeedback(`${label} 为空，未复制`);
      showToast(`${label} 为空`);
      return;
    }
    const api = getApi();
    try {
      if (api && typeof api.copy_text === "function") {
        const res = await api.copy_text(str);
        if (res && res.ok) {
          setFeedback(`已复制 ${label}（${str.length} 字符）`);
          showToast(`已复制 ${label}`);
          return;
        }
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(str);
        setFeedback(`已复制 ${label}（${str.length} 字符）`);
        showToast(`已复制 ${label}`);
        return;
      }
      throw new Error("剪贴板不可用");
    } catch (err) {
      setFeedback(`复制失败：${err.message || err}`);
      showToast("复制失败");
    }
  }

  /* ========================================================================
     Windows 原生桌面通知模式与静音偏好控制（localStorage + 后端同步）
     ======================================================================== */

  function loadNotificationPrefs() {
    try {
      const raw = safeStorageGet(NOTIFY_PREFS_STORAGE_KEY, "");
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && VALID_NOTIFY_MODES.includes(parsed.mode)) {
          state.notifyMode = parsed.mode;
        }
        if (parsed && typeof parsed.muted === "boolean") {
          state.notifyMuted = parsed.muted;
        }
      }
    } catch (_err) {
      // 回退默认值（全部通知 + 有声）
    }
  }

  function saveNotificationPrefs() {
    safeStorageSet(
      NOTIFY_PREFS_STORAGE_KEY,
      JSON.stringify({ mode: state.notifyMode, muted: state.notifyMuted })
    );
  }

  function renderNotificationControls() {
    if (el.btnNotifyMode) {
      const mode = VALID_NOTIFY_MODES.includes(state.notifyMode) ? state.notifyMode : "all";
      el.btnNotifyMode.classList.toggle("active", mode === "all");
      el.btnNotifyMode.classList.toggle("popped", mode === "alerts_only");
      el.btnNotifyMode.setAttribute("aria-pressed", mode !== "off" ? "true" : "false");
      if (el.notifyModeIcon) {
        el.notifyModeIcon.innerHTML = mode === "off" ? SVG_BELL_OFF : SVG_BELL_ON;
      }
      if (el.notifyModeLabel) {
        el.notifyModeLabel.textContent = NOTIFY_MODE_LABELS[mode] || "通知：全部";
      }
      const nextIdx = (VALID_NOTIFY_MODES.indexOf(mode) + 1) % VALID_NOTIFY_MODES.length;
      const nextLabel = NOTIFY_MODE_SHORT[VALID_NOTIFY_MODES[nextIdx]];
      el.btnNotifyMode.title = `当前桌面通知模式：${NOTIFY_MODE_SHORT[mode]}（点击切换为「${nextLabel}」）`;
    }

    if (el.btnNotifyMute) {
      const muted = Boolean(state.notifyMuted);
      el.btnNotifyMute.classList.toggle("active", !muted);
      el.btnNotifyMute.classList.toggle("is-dimmed", state.notifyMode === "off");
      el.btnNotifyMute.setAttribute("aria-pressed", muted ? "true" : "false");
      if (el.notifyMuteIcon) {
        el.notifyMuteIcon.innerHTML = muted ? SVG_SOUND_OFF : SVG_SOUND_ON;
      }
      if (el.notifyMuteLabel) {
        el.notifyMuteLabel.textContent = muted ? "静音" : "有声";
      }
      el.btnNotifyMute.title = muted
        ? "当前通知已静音（点击开启系统默认提示音）"
        : "当前通知开启系统默认提示音（点击静音）";
    }
  }

  function syncNotificationPrefsToBackend() {
    const api = getApi();
    if (!api || typeof api.set_notification_prefs !== "function") return;
    api.set_notification_prefs(state.notifyMode, state.notifyMuted).catch(() => {});
  }

  /* ========================================================================
     工作区面板独立隐藏 / 恢复 / 游离联动 + 可拖动分栏（双击复位）
     ======================================================================== */

  function loadPanelVisibility() {
    try {
      const raw = safeStorageGet(VISIBILITY_STORAGE_KEY, "");
      if (raw) {
        const parsed = JSON.parse(raw);
        if (typeof parsed.tasks === "boolean") state.showTasksPane = parsed.tasks;
        if (typeof parsed.logs === "boolean") state.showLogsPane = parsed.logs;
      }
    } catch (_err) {
      // 回退默认双开
    }
  }

  function savePanelVisibility() {
    safeStorageSet(
      VISIBILITY_STORAGE_KEY,
      JSON.stringify({ tasks: state.showTasksPane, logs: state.showLogsPane })
    );
  }

  function applyWorkspaceLayout() {
    if (state.popoutPanel) return;

    const tasksPopped = state.popouts.has("tasks");
    const logsPopped = state.popouts.has("logs");
    const tasksVisible = state.showTasksPane && !tasksPopped;
    const logsVisible = state.showLogsPane && !logsPopped;

    // 同步工具栏两个轻量开关胶囊
    if (el.btnToggleTasksPane) {
      el.btnToggleTasksPane.classList.toggle("active", tasksVisible);
      el.btnToggleTasksPane.classList.toggle("popped", tasksPopped);
      el.btnToggleTasksPane.setAttribute("aria-pressed", tasksVisible ? "true" : "false");
      el.btnToggleTasksPane.querySelector(".toggle-label").textContent = tasksPopped
        ? "任务看板 · 游离"
        : "任务看板";
      el.btnToggleTasksPane.title = tasksPopped
        ? "任务看板正在独立窗口运行（点击停靠归位）"
        : tasksVisible
        ? "点击隐藏任务看板"
        : "点击恢复显示任务看板";
    }

    if (el.btnToggleLogsPane) {
      el.btnToggleLogsPane.classList.toggle("active", logsVisible);
      el.btnToggleLogsPane.classList.toggle("popped", logsPopped);
      el.btnToggleLogsPane.setAttribute("aria-pressed", logsVisible ? "true" : "false");
      el.btnToggleLogsPane.querySelector(".toggle-label").textContent = logsPopped
        ? "实时日志 · 游离"
        : "实时日志";
      el.btnToggleLogsPane.title = logsPopped
        ? "实时日志正在独立窗口运行（点击停靠归位）"
        : logsVisible
        ? "点击隐藏实时日志"
        : "点击恢复显示实时日志";
    }

    el.paneTop.classList.toggle("hidden", !tasksVisible);
    el.paneBottom.classList.toggle("hidden", !logsVisible);
    el.workspaceSplitter.classList.toggle("hidden", !(tasksVisible && logsVisible));

    if (tasksVisible && logsVisible) {
      el.paneTop.style.flex = `0 0 ${state.splitRatio.toFixed(1)}%`;
      el.paneBottom.style.flex = "1 1 0";
      el.workspaceEmptyState.classList.add("hidden");
    } else if (tasksVisible && !logsVisible) {
      el.paneTop.style.flex = "1 1 auto";
      el.workspaceEmptyState.classList.add("hidden");
    } else if (!tasksVisible && logsVisible) {
      el.paneBottom.style.flex = "1 1 auto";
      el.workspaceEmptyState.classList.add("hidden");
    } else {
      // 两个面板均隐藏或已弹出游离
      el.workspaceEmptyState.classList.remove("hidden");
      const hasAnyPopout = tasksPopped || logsPopped;
      const bothPopped = tasksPopped && logsPopped;
      el.emptyStateTitle.textContent = bothPopped
        ? "任务看板与实时日志均已在独立窗口打开"
        : hasAnyPopout
        ? "主窗口工作区暂无停靠面板"
        : "工作区面板已全部隐藏";
      el.emptyStateDesc.textContent = bothPopped
        ? "可直接拖至副屏查看，关闭游离窗口将自动停靠归位，或点击下方按钮一键归位。"
        : "点击下方按钮可一键恢复「任务看板」与「实时日志」，或在上方工具栏按需切换。";
      el.btnRestorePanels.classList.toggle("hidden", bothPopped);
      el.btnDockAllPopouts.classList.toggle("hidden", !hasAnyPopout);
    }
  }

  function setPopoutStateFromBackend(popoutsList) {
    const prev = new Set(state.popouts);
    const next = new Set(Array.isArray(popoutsList) ? popoutsList : []);
    state.popouts = next;

    // 游离窗口关闭归位时，自动确保对应面板恢复为可见状态
    if (prev.has("tasks") && !next.has("tasks")) {
      state.showTasksPane = true;
      savePanelVisibility();
      showToast("任务看板已自动停靠归位");
    }
    if (prev.has("logs") && !next.has("logs")) {
      state.showLogsPane = true;
      savePanelVisibility();
      showToast("实时日志已自动停靠归位");
    }
    applyWorkspaceLayout();
  }

  // 供后端在游离窗口关闭时直接通知主窗即时归位
  window.__agyOnPopoutStateChanged = (popoutsList) => {
    setPopoutStateFromBackend(popoutsList);
  };

  function initSplitter() {
    const savedRatio = parseFloat(safeStorageGet(SPLIT_STORAGE_KEY, String(DEFAULT_SPLIT_RATIO)));
    if (!Number.isNaN(savedRatio) && savedRatio >= 24 && savedRatio <= 78) {
      state.splitRatio = savedRatio;
    }

    let dragging = false;

    const onMove = (evt) => {
      if (!dragging) return;
      const rect = el.splitWorkspace.getBoundingClientRect();
      if (rect.height <= 0) return;
      const offsetY = evt.clientY - rect.top;
      const ratio = Math.max(24, Math.min(78, (offsetY / rect.height) * 100));
      state.splitRatio = ratio;
      el.paneTop.style.flex = `0 0 ${ratio.toFixed(1)}%`;
      safeStorageSet(SPLIT_STORAGE_KEY, ratio.toFixed(1));
    };

    const onUp = () => {
      if (!dragging) return;
      dragging = false;
      el.workspaceSplitter.classList.remove("dragging");
      document.body.style.cursor = "";
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };

    el.workspaceSplitter.addEventListener("mousedown", (evt) => {
      evt.preventDefault();
      dragging = true;
      el.workspaceSplitter.classList.add("dragging");
      document.body.style.cursor = "row-resize";
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    });

    // 双击分隔条一键复位默认分栏比例
    el.workspaceSplitter.addEventListener("dblclick", () => {
      state.splitRatio = DEFAULT_SPLIT_RATIO;
      el.paneTop.style.flex = `0 0 ${DEFAULT_SPLIT_RATIO}%`;
      safeStorageSet(SPLIT_STORAGE_KEY, String(DEFAULT_SPLIT_RATIO));
      showToast("已复位默认分栏比例");
    });

    // 支持键盘微调分栏高度
    el.workspaceSplitter.addEventListener("keydown", (evt) => {
      if (evt.key !== "ArrowUp" && evt.key !== "ArrowDown") return;
      evt.preventDefault();
      const next = Math.max(24, Math.min(78, state.splitRatio + (evt.key === "ArrowUp" ? -4 : 4)));
      state.splitRatio = next;
      el.paneTop.style.flex = `0 0 ${next.toFixed(1)}%`;
      safeStorageSet(SPLIT_STORAGE_KEY, next.toFixed(1));
    });
  }

  /* ========================================================================
     任务详情抽屉左边缘拖拽调宽（默认 44%，最大 78%，记忆到 localStorage）
     ======================================================================== */

  function applyDrawerWidth(pct, persist = false) {
    if (state.popoutPanel === "detail") return;
    const clamped = Math.max(28, Math.min(78, Number(pct) || DEFAULT_DRAWER_WIDTH_PCT));
    state.drawerWidthPct = clamped;
    el.taskDetailDrawer.style.width = `${clamped.toFixed(1)}%`;
    if (persist) {
      safeStorageSet(DRAWER_WIDTH_STORAGE_KEY, clamped.toFixed(1));
    }
  }

  function initDrawerResizer() {
    const savedWidth = parseFloat(
      safeStorageGet(DRAWER_WIDTH_STORAGE_KEY, String(DEFAULT_DRAWER_WIDTH_PCT))
    );
    if (!Number.isNaN(savedWidth) && savedWidth >= 28 && savedWidth <= 78) {
      state.drawerWidthPct = savedWidth;
    }
    applyDrawerWidth(state.drawerWidthPct, false);

    if (!el.drawerResizer) return;
    let dragging = false;

    const onMove = (evt) => {
      if (!dragging) return;
      const wrapRect = el.taskContentWrap.getBoundingClientRect();
      if (wrapRect.width <= 0) return;
      const desiredPx = wrapRect.right - evt.clientX;
      const rawPct = (desiredPx / wrapRect.width) * 100;
      const minPct = Math.min(44, (360 / wrapRect.width) * 100);
      const clamped = Math.max(minPct, Math.min(78, rawPct));
      applyDrawerWidth(clamped, true);
    };

    const onUp = () => {
      if (!dragging) return;
      dragging = false;
      el.drawerResizer.classList.remove("dragging");
      el.taskDetailDrawer.classList.remove("resizing");
      document.body.style.cursor = "";
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };

    el.drawerResizer.addEventListener("mousedown", (evt) => {
      evt.preventDefault();
      dragging = true;
      el.drawerResizer.classList.add("dragging");
      el.taskDetailDrawer.classList.add("resizing");
      document.body.style.cursor = "col-resize";
      window.addEventListener("mousemove", onMove);
      window.addEventListener("mouseup", onUp);
    });

    el.drawerResizer.addEventListener("dblclick", () => {
      applyDrawerWidth(DEFAULT_DRAWER_WIDTH_PCT, true);
      showToast("已复位详情抽屉默认宽度");
    });
  }

  /* ========================================================================
     任务详情轻量正则美化器（严格先转义 HTML 实体，零外部依赖、防 XSS）
     ======================================================================== */

  function renderInlineMarkdown(escapedLine) {
    // 行内代码占位保护，防止代码中的 ** 被加粗正则误匹配
    const codeTokens = [];
    const withTokens = escapedLine.replace(/`([^`\n]+)`/g, (_m, code) => {
      const idx = codeTokens.length;
      codeTokens.push(`<code class="md-inline-code mono">${code}</code>`);
      return `\u0000IC${idx}\u0000`;
    });

    const withBold = withTokens.replace(/\*\*([^*\n]+?)\*\*/g, '<strong class="md-strong">$1</strong>');
    return withBold.replace(/\u0000IC(\d+)\u0000/g, (_m, idx) => codeTokens[Number(idx)] || "");
  }

  function renderMarkdownBodyHtml(escapedChunk) {
    // 1. 提取围栏代码块并占位保护
    const codeBlocks = [];
    const textWithPlaceholders = escapedChunk.replace(
      /```([A-Za-z0-9_+#.-]*)[ \t]*\r?\n([\s\S]*?)```/g,
      (_m, lang, body) => {
        const idx = codeBlocks.length;
        const cleanLang = (lang || "").trim();
        const trimmedBody = body.replace(/\r?\n$/, "");
        const langBar = cleanLang ? `<div class="md-code-lang mono">${cleanLang}</div>` : "";
        codeBlocks.push(
          `<div class="md-code-block">${langBar}<pre class="md-code-pre mono"><code>${trimmedBody}</code></pre></div>`
        );
        return `\n\u0000CB${idx}\u0000\n`;
      }
    );

    // 2. 逐行渲染标题、分隔线、列表与段落
    const lines = textWithPlaceholders.split(/\r?\n/);
    const out = [];
    let paragraphBuf = [];

    const flushParagraph = () => {
      if (paragraphBuf.length === 0) return;
      out.push(`<p class="md-p">${paragraphBuf.join("<br />")}</p>`);
      paragraphBuf = [];
    };

    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed) {
        flushParagraph();
        continue;
      }
      const cbMatch = /^\u0000CB(\d+)\u0000$/.exec(trimmed);
      if (cbMatch) {
        flushParagraph();
        out.push(codeBlocks[Number(cbMatch[1])] || "");
        continue;
      }
      if (/^(?:-{3,}|\*{3,})$/.test(trimmed)) {
        flushParagraph();
        out.push('<hr class="md-hr" />');
        continue;
      }
      const h3 = /^###\s+(.+)$/.exec(trimmed);
      if (h3) {
        flushParagraph();
        out.push(`<h5 class="md-h3">${renderInlineMarkdown(h3[1])}</h5>`);
        continue;
      }
      const h2 = /^##\s+(.+)$/.exec(trimmed);
      if (h2) {
        flushParagraph();
        out.push(`<h4 class="md-h2">${renderInlineMarkdown(h2[1])}</h4>`);
        continue;
      }
      const h1 = /^#\s+(.+)$/.exec(trimmed);
      if (h1) {
        flushParagraph();
        out.push(`<h3 class="md-h1">${renderInlineMarkdown(h1[1])}</h3>`);
        continue;
      }
      const ul = /^[-*]\s+(.+)$/.exec(trimmed);
      if (ul) {
        flushParagraph();
        out.push(
          `<div class="md-list-item"><span class="md-list-marker">•</span><span class="md-list-text">${renderInlineMarkdown(
            ul[1]
          )}</span></div>`
        );
        continue;
      }
      const ol = /^(\d+\.)\s+(.+)$/.exec(trimmed);
      if (ol) {
        flushParagraph();
        out.push(
          `<div class="md-list-item"><span class="md-list-marker mono">${ol[1]}</span><span class="md-list-text">${renderInlineMarkdown(
            ol[2]
          )}</span></div>`
        );
        continue;
      }
      paragraphBuf.push(renderInlineMarkdown(line));
    }
    flushParagraph();
    return out.join("");
  }

  function renderPrettyDetailHtml(rawText) {
    // 铁律：先做完整 HTML 实体转义，杜绝任何 XSS 注入可能
    const escaped = escapeHtml(rawText || "");
    if (!escaped.trim()) {
      return '<div class="md-section"><div class="md-section-body"><p class="md-p">（暂无详情内容）</p></div></div>';
    }

    // 按 `=== 区块名 ===` 切分为结构化小节卡片
    const sectionRe = /^=== (.+?) ===$/gm;
    const sections = [];
    let lastIndex = 0;
    let currentTitle = "";
    let match;

    while ((match = sectionRe.exec(escaped)) !== null) {
      const chunk = escaped.slice(lastIndex, match.index).trim();
      if (chunk || currentTitle) {
        sections.push({ title: currentTitle, body: chunk });
      }
      currentTitle = match[1].trim();
      lastIndex = sectionRe.lastIndex;
    }
    const tail = escaped.slice(lastIndex).trim();
    if (tail || currentTitle) {
      sections.push({ title: currentTitle, body: tail });
    }

    if (sections.length === 0) {
      return `<div class="md-section"><div class="md-section-body">${renderMarkdownBodyHtml(escaped)}</div></div>`;
    }

    return sections
      .map((sec) => {
        const titleHtml = sec.title ? `<h4 class="md-section-title mono">${sec.title}</h4>` : "";
        const bodyHtml = renderMarkdownBodyHtml(sec.body);
        return `<section class="md-section">${titleHtml}<div class="md-section-body">${bodyHtml}</div></section>`;
      })
      .join("");
  }

  function applyDetailViewMode(mode, persist = true) {
    const valid = mode === "raw" ? "raw" : "pretty";
    state.detailViewMode = valid;
    if (persist) {
      safeStorageSet(DETAIL_VIEW_STORAGE_KEY, valid);
    }
    if (el.detailViewToggle) {
      el.detailViewToggle.querySelectorAll("[data-detail-view]").forEach((btn) => {
        btn.classList.toggle("active", btn.getAttribute("data-detail-view") === valid);
      });
    }
    el.detailPrettyContent.classList.toggle("hidden", valid !== "pretty");
    el.detailTextContent.classList.toggle("hidden", valid !== "raw");
  }

  /* ========================================================================
     策略栏、状态卡片与配额进度条渲染
     ======================================================================== */

  function renderPolicy(policy, activeCount) {
    if (!policy || !el.policyBar) return;
    const skip = Boolean(policy.skip_permissions);
    el.policyBar.classList.toggle("policy-danger", skip);
    el.policyBar.classList.toggle("policy-safe", !skip);
    el.policyIcon.textContent = skip ? "!" : "✓";
    el.policyMessage.textContent = skip
      ? "高危警示：skip_permissions 已开启（免审批危险模式）— 用毕请在 config.json 关闭"
      : "安全模式：skip_permissions 已关闭（默认权限审批生效）";

    const mode = policy.default_mode || "auto";
    const maxConc = policy.max_concurrent_tasks ?? 2;
    const blockSelf = policy.block_self_dir !== false;
    const dcr = Boolean(policy.enable_dcr);
    const timeout = policy.default_timeout_sec ?? 600;

    const pills = [
      { text: `mode: ${mode}`, warn: false },
      { text: `max_concurrent: ${activeCount}/${maxConc}`, warn: activeCount >= maxConc && maxConc > 0 },
      { text: `block_self_dir: ${blockSelf ? "开" : "关"}`, warn: !blockSelf },
      { text: `DCR: ${dcr ? "开" : "关"}`, warn: dcr },
      { text: `timeout: ${timeout}s`, warn: false },
    ];
    el.policyPills.innerHTML = pills
      .map((p) => `<span class="pill mono${p.warn ? " pill-warn" : ""}">${escapeHtml(p.text)}</span>`)
      .join("");
  }

  function formatResetCountdownLocal(resetTimeIso) {
    if (!resetTimeIso) return "";
    const targetMs = Date.parse(resetTimeIso);
    if (Number.isNaN(targetMs)) return "";
    const now = new Date();
    const deltaSec = Math.floor((targetMs - now.getTime()) / 1000);
    if (deltaSec <= 0) return "已到重置点，可刷新";

    const target = new Date(targetMs);
    const pad2 = (n) => String(n).padStart(2, "0");
    const sameDay =
      target.getFullYear() === now.getFullYear() &&
      target.getMonth() === now.getMonth() &&
      target.getDate() === now.getDate();

    const days = Math.floor(deltaSec / 86400);
    let rem = deltaSec % 86400;
    const hours = Math.floor(rem / 3600);
    rem %= 3600;
    const mins = Math.floor(rem / 60);
    const secs = rem % 60;

    let span = "";
    let atStr = "";
    if (days > 0) {
      span = `${days}d ${hours}h`;
      atStr = `${pad2(target.getMonth() + 1)}-${pad2(target.getDate())} ${pad2(target.getHours())}:${pad2(target.getMinutes())}`;
    } else if (hours > 0) {
      span = `${hours}h ${pad2(mins)}m`;
      atStr = sameDay
        ? `${pad2(target.getHours())}:${pad2(target.getMinutes())}`
        : `${pad2(target.getMonth() + 1)}-${pad2(target.getDate())} ${pad2(target.getHours())}:${pad2(target.getMinutes())}`;
    } else if (mins > 0) {
      span = `${mins}m ${pad2(secs)}s`;
      atStr = `${pad2(target.getHours())}:${pad2(target.getMinutes())}`;
    } else {
      span = `${secs}s`;
      atStr = `${pad2(target.getHours())}:${pad2(target.getMinutes())}:${pad2(target.getSeconds())}`;
    }
    return `${span} 后重置 (${atStr})`;
  }

  function severityClass(pct) {
    if (pct < 20) return "sev-danger";
    if (pct < 50) return "sev-warn";
    return "sev-ok";
  }

  function renderQuotaCard() {
    if (!el.quotaBody) return;
    el.quotaUpdatedAt.textContent = state.quotaUpdatedAt
      ? `更新于 ${state.quotaUpdatedAt}`
      : state.usageBusy
      ? "查询中…"
      : "未更新";

    const items = state.quotaItems || [];
    if (state.quotaOk && items.length > 0) {
      const minPct = Math.min(...items.map((x) => Number(x.remaining_pct || 0)));
      el.quotaDot.className = `status-dot ${
        minPct < 20 ? "dot-danger" : minPct < 50 ? "dot-warn" : "dot-online"
      }`;
      el.quotaBody.classList.toggle("single-col", items.length === 1);
      el.quotaBody.innerHTML = items
        .slice(0, 4)
        .map((item, idx) => {
          const pct = Math.max(0, Math.min(100, Number(item.remaining_pct || 0)));
          const sev = severityClass(pct);
          const label = `${item.short_group || ""} ${item.short_window || ""}`.trim();
          const cd = formatResetCountdownLocal(item.reset_time) || item.countdown || "";
          return `
            <div class="quota-row" data-quota-idx="${idx}">
              <div class="quota-row-top">
                <span class="quota-label" title="${escapeHtml(item.group || label)}">${escapeHtml(label)}</span>
                <span class="quota-right mono">
                  <span class="quota-countdown" data-reset-iso="${escapeHtml(item.reset_time || "")}">${escapeHtml(cd)}</span>
                  <span class="quota-pct ${sev}">${pct.toFixed(1)}%</span>
                </span>
              </div>
              <div class="quota-track">
                <div class="quota-fill ${sev}" style="width: ${pct.toFixed(1)}%"></div>
              </div>
            </div>
          `;
        })
        .join("");
    } else {
      el.quotaDot.className = `status-dot ${
        state.usageBusy ? "dot-warn" : state.quotaOk ? "dot-online" : "dot-danger"
      }`;
      el.quotaBody.classList.add("single-col");
      el.quotaBody.innerHTML = `<div class="quota-placeholder">${escapeHtml(state.quotaSummary || "暂无配额数据")}</div>`;
    }
  }

  function tickLocalTimers() {
    document.querySelectorAll("[data-reset-iso]").forEach((node) => {
      const iso = node.getAttribute("data-reset-iso");
      if (iso) {
        node.textContent = formatResetCountdownLocal(iso);
      }
    });

    const nowMs = Date.now();
    for (const task of state.tasks) {
      if (task.status !== "running") continue;
      const started = task.started_at || task.created_at;
      if (!started) continue;
      const startMs = Date.parse(started);
      if (Number.isNaN(startMs)) continue;
      const sec = Math.max(0, Math.floor((nowMs - startMs) / 1000));
      const cell = el.taskTableBody.querySelector(`tr[data-task-id="${CSS.escape(task.task_id)}"] .js-elapsed`);
      if (cell) {
        cell.textContent = `${sec}s…`;
      }
    }
  }

  /* ========================================================================
     任务看板渲染与详情滑出面板
     ======================================================================== */

  function getFilteredTasks() {
    const sf = state.statusFilter;
    const kw = state.taskQuery.trim().toLowerCase();
    const activeSet = new Set(["queued", "running"]);
    const failSet = new Set(["failed", "timeout", "interrupted", "cancelled"]);

    return state.tasks.filter((rec) => {
      const st = String(rec.status || "").toLowerCase();
      if (sf === "active" && !activeSet.has(st)) return false;
      if (sf === "completed" && st !== "completed") return false;
      if (sf === "failed" && !failSet.has(st)) return false;
      if (kw) {
        const hay = [
          rec.task_id,
          rec.workspace,
          rec.model,
          rec.mode,
          rec.conversation_id,
          rec.prompt_preview_short,
          rec.detail_text,
        ]
          .filter(Boolean)
          .join("\n")
          .toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
  }

  function badgeClassForStatus(status) {
    const st = String(status || "").toLowerCase();
    if (st === "running" || st === "queued") return `badge-${st}`;
    if (st === "completed") return "badge-completed";
    if (st === "failed" || st === "timeout" || st === "interrupted") return `badge-${st}`;
    if (st === "cancelled") return "badge-cancelled";
    return "badge-default";
  }

  function renderTaskTable() {
    const filtered = getFilteredTasks();
    el.taskCountLabel.textContent = `${filtered.length} / ${state.tasks.length}`;

    if (filtered.length === 0) {
      el.taskTableBody.innerHTML = `<tr class="empty-row"><td colspan="8">${
        state.tasks.length === 0 ? "暂无任务记录（只读 state/tasks.json）" : "没有匹配当前筛选条件的任务"
      }</td></tr>`;
      return;
    }

    const rowsHtml = filtered
      .map((rec) => {
        const tid = String(rec.task_id || "-");
        const isSelected = tid === state.selectedTaskId;
        const highCost = rec.status === "completed" && Number(rec.max_drop_pct || 0) >= 3.0;
        const trClass = [isSelected ? "selected" : "", highCost ? "row-high-cost" : ""].filter(Boolean).join(" ");
        return `
          <tr data-task-id="${escapeHtml(tid)}" class="${trClass}">
            <td class="col-time mono">${escapeHtml(rec.created_local || "-")}</td>
            <td class="col-status"><span class="status-badge ${badgeClassForStatus(rec.status)}">${escapeHtml(rec.status_label || rec.status || "-")}</span></td>
            <td class="col-id mono" title="${escapeHtml(tid)}">${escapeHtml(tid)}</td>
            <td class="col-ws" title="${escapeHtml(rec.workspace || "-")}">${escapeHtml(rec.compact_workspace || "-")}</td>
            <td class="col-num mono js-elapsed">${escapeHtml(rec.elapsed_text || "-")}</td>
            <td class="col-num mono">${escapeHtml(rec.tokens_text || "-")}</td>
            <td class="col-delta mono">${escapeHtml(rec.delta_text || "-")}</td>
            <td class="col-prompt" title="${escapeHtml(rec.prompt_preview_short || "")}">${escapeHtml(rec.prompt_preview_short || "-")}</td>
          </tr>
        `;
      })
      .join("");

    el.taskTableBody.innerHTML = rowsHtml;

    if (state.selectedTaskId && state.tasksById.has(state.selectedTaskId)) {
      renderTaskDetail(state.tasksById.get(state.selectedTaskId), false);
    }
  }

  function renderTaskDetail(rec, reveal = true) {
    if (!rec) return;
    state.selectedTaskId = String(rec.task_id || "");
    state.currentDetailTask = rec;

    el.detailStatusBadge.className = `status-badge ${badgeClassForStatus(rec.status)}`;
    el.detailStatusBadge.textContent = rec.status_label || rec.status || "-";
    el.detailTaskId.textContent = rec.task_id || "-";
    el.detailMetaLine.textContent = `${rec.elapsed_text || "-"} · ${rec.tokens_text || "-"} · ${rec.delta_text || "-"}`;

    const rawDetail = rec.detail_text || "";
    el.detailTextContent.textContent = rawDetail;
    el.detailPrettyContent.innerHTML = renderPrettyDetailHtml(rawDetail);
    applyDetailViewMode(state.detailViewMode, false);

    el.btnCopyPrompt.disabled = !rec.has_prompt;
    el.btnCopyResponse.disabled = !rec.has_response;
    el.btnCopyConvId.disabled = !rec.has_conversation_id;
    el.btnKillTask.classList.toggle("hidden", !rec.is_active);

    if (reveal) {
      el.taskDetailDrawer.classList.remove("hidden");
    }
  }

  function closeTaskDetail() {
    if (state.popoutPanel === "detail") return;
    state.selectedTaskId = null;
    state.currentDetailTask = null;
    el.taskDetailDrawer.classList.add("hidden");
    el.taskTableBody.querySelectorAll("tr.selected").forEach((tr) => tr.classList.remove("selected"));
  }

  function getActiveDetailRecord() {
    if (state.currentDetailTask) return state.currentDetailTask;
    if (state.selectedTaskId) return state.tasksById.get(state.selectedTaskId) || null;
    return null;
  }

  /* ========================================================================
     实时日志渲染与轻量语义着色
     ======================================================================== */

  const TS_PREFIX_RE = /^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?|\d{2}-\d{2} \d{2}:\d{2}:\d{2})/;
  const EVENT_TOKEN_RE = /(\bevent=[A-Za-z0-9_.-]+)/g;

  function classifyLogLine(logKey, line) {
    const low = line.toLowerCase();
    if (line.startsWith("（")) return "log-muted";
    if (logKey === "security") {
      if (/(auth_fail|denied|lockout|rate_limit|reject|status=401|status=403|fail)/.test(low)) {
        return "log-err";
      }
      if (/(probe_blocked|status=404|warn)/.test(low)) {
        return "log-warn";
      }
      return "";
    }
    if (/(\berror\b|\bfail\b|\bfailed\b|\bcritical\b|traceback|exception|失败)/.test(low)) {
      return "log-err";
    }
    if (/(\bwarn\b|\bwarning\b|\btimeout\b|超时)/.test(low)) {
      return "log-warn";
    }
    if (/(\bcompleted\b|200 ok|\bstarted\b|已启动)/.test(low)) {
      return "log-ok";
    }
    return "";
  }

  function formatLogLineHtml(logKey, rawLine) {
    const lineClass = classifyLogLine(logKey, rawLine);
    let tsHtml = "";
    let body = rawLine;
    const tsMatch = TS_PREFIX_RE.exec(rawLine);
    if (tsMatch) {
      tsHtml = `<span class="log-ts">${escapeHtml(tsMatch[1])}</span>`;
      body = rawLine.slice(tsMatch[1].length);
    }

    const escapedBody = escapeHtml(body).replace(
      EVENT_TOKEN_RE,
      '<span class="log-event">$1</span>'
    );
    return `<div class="log-line ${lineClass}">${tsHtml}${escapedBody}</div>`;
  }

  function getFilteredActiveLogText() {
    const raw = state.rawLogs[state.activeLogTab] || "";
    const kw = state.logFilter.trim().toLowerCase();
    if (!kw) return raw;
    const matched = raw.split(/\r?\n/).filter((line) => line.toLowerCase().includes(kw));
    if (matched.length === 0) {
      return `（当前窗口内无匹配关键字「${state.logFilter.trim()}」的日志行）`;
    }
    return matched.join("\n");
  }

  function renderActiveLog(force = false) {
    const key = state.activeLogTab;
    const text = getFilteredActiveLogText();
    if (!force && key === state.lastRenderedLogKey && text === state.lastRenderedLogText) {
      return;
    }
    state.lastRenderedLogKey = key;
    state.lastRenderedLogText = text;

    const prevTop = el.logViewport.scrollTop;
    const lines = text.split(/\r?\n/);
    el.logViewport.innerHTML = lines.map((line) => formatLogLineHtml(key, line)).join("");

    if (state.autoScroll) {
      el.logViewport.scrollTop = el.logViewport.scrollHeight;
    } else {
      el.logViewport.scrollTop = prevTop;
    }
  }

  /* ========================================================================
     后端数据拉取与游离窗口控制（纯 js_api 内存桥接）
     ======================================================================== */

  function setServiceButtonsDisabled(disabled) {
    el.btnRestartBridge.disabled = disabled;
    el.btnStopBridge.disabled = disabled;
    el.btnToggleFunnel.disabled = disabled;
  }

  function applyStatusPayload(data) {
    if (!data) return;

    if (!state.popoutPanel) {
      const syncedAt = data.synced_at || "";

      const localOk = Boolean(data.local_ok);
      el.localEndpoint.textContent = `${data.host || "127.0.0.1"}:${data.port || 8765}`;
      el.localDot.className = `status-dot ${localOk ? "dot-online dot-breathing" : "dot-danger"}`;
      el.localValue.textContent = data.local_text || "-";
      el.localSub.textContent = localOk
        ? `健康探测正常 · ${syncedAt}`
        : `服务未响应 · ${syncedAt}`;

      const funnelOk = Boolean(data.funnel_ok);
      state.funnelOn = funnelOk;
      const pubHost = String(data.public_host || "Tailscale").trim();
      el.funnelHost.textContent = pubHost || "HTTPS 443";
      el.funnelHost.title = data.public_base_url || pubHost;
      el.funnelDot.className = `status-dot ${funnelOk ? "dot-online dot-breathing" : "dot-muted"}`;
      el.funnelValue.textContent = data.funnel_text || "-";
      el.funnelSub.textContent = funnelOk ? "公网 MCP HTTPS 443 可访问" : "当前仅限本机访问";

      el.btnToggleFunnel.textContent = funnelOk ? "关闭 Funnel" : "开启 Funnel";
      el.btnToggleFunnel.setAttribute("data-funnel-target", funnelOk ? "off" : "on");
      el.btnToggleFunnel.classList.toggle("btn-danger-subtle", funnelOk);
      el.btnToggleFunnel.classList.toggle("btn-warn-subtle", !funnelOk);

      el.headerSubtitle.textContent = `${
        localOk ? "本地服务在线" : "本地服务离线"
      } · ${funnelOk ? "Funnel 已开启" : "Funnel 已关闭"} · 最近同步 ${syncedAt}`;

      if (Array.isArray(data.popouts)) {
        setPopoutStateFromBackend(data.popouts);
      }

      const countsForPolicy = data.counts || {};
      renderPolicy(data.policy, Number(countsForPolicy.active ?? 0));
    }

    const counts = data.counts || {};
    el.cntAll.textContent = String(counts.all ?? 0);
    el.cntActive.textContent = String(counts.active ?? 0);
    el.cntCompleted.textContent = String(counts.completed ?? 0);
    el.cntFailed.textContent = String(counts.failed ?? 0);

    state.tasks = Array.isArray(data.tasks) ? data.tasks : [];
    state.tasksById = new Map(state.tasks.map((t) => [String(t.task_id || ""), t]));
    renderTaskTable();
  }

  async function refreshStatus() {
    if (state.statusBusy) return;
    const api = getApi();
    if (!api) return;
    state.statusBusy = true;
    try {
      const data = await api.get_status();
      applyStatusPayload(data);
    } catch (err) {
      setFeedback(`状态刷新失败：${err.message || err}`);
    } finally {
      state.statusBusy = false;
    }
  }

  async function refreshDetailPopout(taskId) {
    const tid = String(taskId || state.popoutTaskId || "").trim();
    if (!tid || state.detailBusy) return;
    const api = getApi();
    if (!api || typeof api.get_task_detail !== "function") return;
    state.detailBusy = true;
    try {
      const res = await api.get_task_detail(tid);
      if (res && res.ok && res.task) {
        renderTaskDetail(res.task, true);
      } else {
        el.detailTaskId.textContent = tid;
        el.detailMetaLine.textContent = (res && res.message) || "未找到该任务";
        el.detailTextContent.textContent = (res && res.message) || "未找到该任务记录";
        el.detailPrettyContent.innerHTML = renderPrettyDetailHtml((res && res.message) || "未找到该任务记录");
      }
    } catch (err) {
      showToast(`刷新详情失败：${err.message || err}`);
    } finally {
      state.detailBusy = false;
    }
  }

  // 供后端在游离详情窗已打开时切换到新任务
  window.__agySelectDetailTask = (newTaskId) => {
    const tid = String(newTaskId || "").trim();
    if (!tid) return;
    state.popoutTaskId = tid;
    state.selectedTaskId = tid;
    refreshDetailPopout(tid);
  };

  async function refreshUsage(showFeedbackText = false) {
    if (state.usageBusy || state.popoutPanel) return;
    const api = getApi();
    if (!api) return;
    state.usageBusy = true;
    el.quotaDot.className = "status-dot dot-warn";
    el.quotaUpdatedAt.textContent = "查询中…";
    if (showFeedbackText) {
      setFeedback("正在查询 Antigravity 配额（零消耗）…", true);
    }
    try {
      const data = await api.get_usage();
      state.quotaOk = Boolean(data && data.ok);
      state.quotaItems = Array.isArray(data && data.items) ? data.items : [];
      state.quotaSummary = (data && data.summary) || "暂无配额数据";
      state.quotaUpdatedAt = (data && data.updated_at) || "";
      renderQuotaCard();
      if (showFeedbackText) {
        setFeedback(state.quotaOk ? "配额已刷新" : state.quotaSummary);
      }
    } catch (err) {
      state.quotaOk = false;
      state.quotaItems = [];
      state.quotaSummary = `查询失败：${err.message || err}`;
      renderQuotaCard();
      if (showFeedbackText) {
        setFeedback(state.quotaSummary);
      }
    } finally {
      state.usageBusy = false;
    }
  }

  async function refreshLogs(force = false) {
    if (state.logsBusy) return;
    const api = getApi();
    if (!api) return;
    state.logsBusy = true;
    try {
      const data = await api.get_logs(state.logLines);
      if (data && data.logs) {
        state.rawLogs = {
          server: data.logs.server || "",
          security: data.logs.security || "",
          restart: data.logs.restart || "",
        };
      }
      if (data && data.security_stats) {
        const s = data.security_stats;
        el.securityStatsText.textContent = `安全审计近窗：总 ${s.total} · 探测拦截 ${s.probe_blocked} · 鉴权/限流 ${s.auth_or_rate} · 重启 ${s.restart}`;
      }
      renderActiveLog(force);
    } catch (_err) {
      // 忽略单次日志读取瞬态异常
    } finally {
      state.logsBusy = false;
    }
  }

  async function requestPopout(panelId, taskId = "") {
    const api = getApi();
    if (!api || typeof api.popout_panel !== "function") {
      showToast("当前环境不支持弹出独立窗口");
      return;
    }
    try {
      const res = await api.popout_panel(panelId, taskId);
      if (res && res.ok) {
        if (Array.isArray(res.popouts)) {
          setPopoutStateFromBackend(res.popouts);
        }
        if (panelId === "detail" && !state.popoutPanel) {
          closeTaskDetail();
        }
        showToast(res.reused ? "已聚焦独立窗口" : "已弹出独立窗口");
      } else {
        showToast((res && res.message) || "弹出独立窗口失败");
      }
    } catch (err) {
      showToast(`弹出独立窗口失败：${err.message || err}`);
    }
  }

  async function requestDock(panelId) {
    const api = getApi();
    if (!api || typeof api.dock_panel !== "function") return;
    if (state.popoutPanel && state.dockBusy) return;
    if (state.popoutPanel) state.dockBusy = true;
    try {
      const res = await api.dock_panel(panelId);
      if (!state.popoutPanel && res && Array.isArray(res.popouts)) {
        setPopoutStateFromBackend(res.popouts);
      }
    } catch (err) {
      // 游离窗口关闭自身时 WebView2 桥接卸载引发的断开属预期行为，静默忽略
      if (!state.popoutPanel) {
        showToast(`停靠归位失败：${err.message || err}`);
      }
    } finally {
      state.dockBusy = false;
    }
  }

  async function executeServiceAction(action, pendingText) {
    if (state.actionBusy) {
      showToast("上一项操作仍在执行，请稍候");
      return;
    }
    const api = getApi();
    if (!api) return;
    state.actionBusy = true;
    setServiceButtonsDisabled(true);
    setFeedback(pendingText, true);
    try {
      const res = await api.run_service_action(action);
      const msg = (res && res.message) || (res && res.ok ? "操作完成" : "操作失败");
      setFeedback(msg, false);
      showToast(msg);
    } catch (err) {
      const msg = `操作失败：${err.message || err}`;
      setFeedback(msg, false);
      showToast(msg);
    } finally {
      state.actionBusy = false;
      setServiceButtonsDisabled(false);
      await Promise.all([refreshStatus(), refreshLogs(true)]);
    }
  }

  /* ========================================================================
     交互事件绑定
     ======================================================================== */

  function bindEvents() {
    // 顶部常规操作
    el.btnRefreshAll.addEventListener("click", async () => {
      setFeedback("正在刷新状态与日志…", true);
      await Promise.all([refreshStatus(), refreshLogs(true)]);
      setFeedback("状态与日志已刷新");
    });

    el.btnRefreshUsage.addEventListener("click", () => {
      refreshUsage(true);
    });

    el.btnOpenProject.addEventListener("click", async () => {
      const api = getApi();
      if (!api) return;
      const res = await api.open_project_dir();
      if (res && !res.ok) {
        showToast(res.message || "打开目录失败");
      }
    });

    // 工具栏独立面板显隐开关
    el.btnToggleTasksPane.addEventListener("click", () => {
      if (state.popouts.has("tasks")) {
        requestDock("tasks");
        return;
      }
      state.showTasksPane = !state.showTasksPane;
      savePanelVisibility();
      applyWorkspaceLayout();
    });

    el.btnToggleLogsPane.addEventListener("click", () => {
      if (state.popouts.has("logs")) {
        requestDock("logs");
        return;
      }
      state.showLogsPane = !state.showLogsPane;
      savePanelVisibility();
      applyWorkspaceLayout();
    });

    // 工具栏 Windows 原生通知模式与静音切换
    if (el.btnNotifyMode) {
      el.btnNotifyMode.addEventListener("click", () => {
        const idx = VALID_NOTIFY_MODES.indexOf(state.notifyMode);
        const nextMode = VALID_NOTIFY_MODES[(idx + 1) % VALID_NOTIFY_MODES.length];
        state.notifyMode = nextMode;
        saveNotificationPrefs();
        renderNotificationControls();
        syncNotificationPrefsToBackend();
        showToast(`桌面通知：${NOTIFY_MODE_SHORT[nextMode]}`);
      });
    }

    if (el.btnNotifyMute) {
      el.btnNotifyMute.addEventListener("click", () => {
        state.notifyMuted = !state.notifyMuted;
        saveNotificationPrefs();
        renderNotificationControls();
        syncNotificationPrefsToBackend();
        showToast(state.notifyMuted ? "通知提示音已静音" : "通知提示音已开启");
      });
    }

    // 空态一键恢复 / 一键全部归位
    el.btnRestorePanels.addEventListener("click", () => {
      state.showTasksPane = true;
      state.showLogsPane = true;
      savePanelVisibility();
      applyWorkspaceLayout();
      showToast("已恢复全部工作区面板");
    });

    el.btnDockAllPopouts.addEventListener("click", async () => {
      await requestDock("all");
      state.showTasksPane = true;
      state.showLogsPane = true;
      savePanelVisibility();
      applyWorkspaceLayout();
      showToast("全部游离窗口已停靠归位");
    });

    // 三面板弹出与停靠按钮
    el.btnPopoutTasks.addEventListener("click", () => requestPopout("tasks"));
    el.btnPopoutLogs.addEventListener("click", () => requestPopout("logs"));
    el.btnPopoutDetail.addEventListener("click", () => {
      const rec = getActiveDetailRecord();
      if (!rec || !rec.task_id) {
        showToast("请先选中一条任务");
        return;
      }
      requestPopout("detail", rec.task_id);
    });

    // 面板标题栏 ×：主窗口隐藏面板并同步胶囊/布局/localStorage；游离窗口停靠归位并关闭自身窗口
    const closePane = (panelId) => {
      if (state.popoutPanel) {
        requestDock(state.popoutPanel || panelId);
        return;
      }
      if (panelId === "tasks") {
        state.showTasksPane = false;
        setFeedback("已隐藏任务看板（可在工具栏重新开启）");
      } else if (panelId === "logs") {
        state.showLogsPane = false;
        setFeedback("已隐藏实时日志（可在工具栏重新开启）");
      }
      savePanelVisibility();
      applyWorkspaceLayout();
    };
    el.btnCloseTasksPane.addEventListener("click", () => closePane("tasks"));
    el.btnCloseLogsPane.addEventListener("click", () => closePane("logs"));

    el.btnDockTasks.addEventListener("click", () => requestDock("tasks"));
    el.btnDockLogs.addEventListener("click", () => requestDock("logs"));
    el.btnDockDetail.addEventListener("click", () => requestDock("detail"));

    // 详情 美化 / 原文 视图切换
    el.detailViewToggle.addEventListener("click", (evt) => {
      const btn = evt.target.closest("[data-detail-view]");
      if (!btn) return;
      applyDetailViewMode(btn.getAttribute("data-detail-view"), true);
    });

    // 服务控制与高危操作（均走页内确认弹窗）
    el.btnRestartBridge.addEventListener("click", async () => {
      const ok = await openConfirmModal({
        title: "确认重启桥接服务",
        message: "将重启本机 AGY MCP Bridge 守护进程，正在进行的请求可能短暂中断。确定继续吗？",
        confirmText: "重启桥接",
        tone: "warn",
      });
      if (ok) {
        executeServiceAction("restart_bridge", "正在重启桥接服务…");
      }
    });

    el.btnStopBridge.addEventListener("click", async () => {
      const ok = await openConfirmModal({
        title: "确认停止桥接服务",
        message: "停止后外部客户端将暂时无法调用本机 agy 桥接服务。\n确定要立即停止桥接服务吗？",
        confirmText: "确认停止",
        tone: "danger",
      });
      if (ok) {
        executeServiceAction("stop_bridge", "正在停止桥接服务…");
      }
    });

    el.btnToggleFunnel.addEventListener("click", async () => {
      const target = el.btnToggleFunnel.getAttribute("data-funnel-target");
      const turningOn = target === "on";
      const ok = await openConfirmModal({
        title: turningOn ? "确认开启 Tailscale Funnel" : "确认关闭 Tailscale Funnel",
        message: turningOn
          ? "开启后本地桥接服务将通过 Tailscale HTTPS 443 暴露至公网。\n确定要开启公网 Funnel 吗？"
          : "关闭后公网 HTTPS 443 入口将立即断开，仅保留本机访问。\n确定要关闭 Funnel 吗？",
        confirmText: turningOn ? "开启 Funnel" : "关闭 Funnel",
        tone: turningOn ? "danger" : "warn",
      });
      if (ok) {
        executeServiceAction(
          turningOn ? "funnel_on" : "funnel_off",
          turningOn ? "正在开启 Funnel…" : "正在关闭 Funnel…"
        );
      }
    });

    // 任务筛选胶囊
    el.taskFilterGroup.addEventListener("click", (evt) => {
      const btn = evt.target.closest("[data-status-filter]");
      if (!btn) return;
      state.statusFilter = btn.getAttribute("data-status-filter") || "all";
      el.taskFilterGroup.querySelectorAll("[data-status-filter]").forEach((node) => {
        node.classList.toggle("active", node === btn);
      });
      renderTaskTable();
    });

    // 任务搜索
    el.taskSearchInput.addEventListener("input", () => {
      state.taskQuery = el.taskSearchInput.value;
      el.btnClearTaskSearch.classList.toggle("hidden", !state.taskQuery);
      renderTaskTable();
    });
    el.btnClearTaskSearch.addEventListener("click", () => {
      el.taskSearchInput.value = "";
      state.taskQuery = "";
      el.btnClearTaskSearch.classList.add("hidden");
      renderTaskTable();
      el.taskSearchInput.focus();
    });

    // 点击任务行打开详情抽屉
    el.taskTableBody.addEventListener("click", (evt) => {
      const tr = evt.target.closest("tr[data-task-id]");
      if (!tr) return;
      const tid = tr.getAttribute("data-task-id");
      const rec = state.tasksById.get(tid);
      if (!rec) return;
      el.taskTableBody.querySelectorAll("tr.selected").forEach((row) => row.classList.remove("selected"));
      tr.classList.add("selected");
      renderTaskDetail(rec, true);
    });

    // 详情面板操作（红线：无论美化/原文模式，始终复制完整未截断、无 HTML 标签的原始文本）
    el.btnCloseDetail.addEventListener("click", closeTaskDetail);
    el.btnCopyDetail.addEventListener("click", () => {
      const rec = getActiveDetailRecord();
      if (rec) copyContent(rec.detail_text, "任务完整详情");
    });
    el.btnCopyPrompt.addEventListener("click", () => {
      const rec = getActiveDetailRecord();
      if (rec) copyContent(rec.prompt_full, "Prompt");
    });
    el.btnCopyResponse.addEventListener("click", () => {
      const rec = getActiveDetailRecord();
      if (rec) copyContent(rec.response_full, "Response");
    });
    el.btnCopyConvId.addEventListener("click", () => {
      const rec = getActiveDetailRecord();
      if (rec) copyContent(rec.conversation_id, "Conversation ID");
    });
    el.btnOpenWorkspace.addEventListener("click", async () => {
      const rec = getActiveDetailRecord();
      const api = getApi();
      if (!rec || !api) return;
      const res = await api.open_workspace(rec.workspace || "");
      if (res && !res.ok) {
        showToast(res.message || "目录不可访问");
      }
    });
    el.btnKillTask.addEventListener("click", async () => {
      const rec = getActiveDetailRecord();
      const api = getApi();
      if (!rec || !api) return;
      const ok = await openConfirmModal({
        title: "确认强制终止任务",
        message: `确定要强制结束任务 ${rec.task_id} 的进程树（PID=${rec.pid || "-"}）吗？`,
        confirmText: "强制终止",
        tone: "danger",
      });
      if (!ok) return;
      setFeedback(`正在终止任务 ${rec.task_id}…`, true);
      try {
        const res = await api.kill_task(rec.task_id);
        const msg = (res && res.message) || "操作完成";
        setFeedback(msg, false);
        showToast(msg);
      } catch (err) {
        setFeedback(`终止失败：${err.message || err}`, false);
      } finally {
        if (state.popoutPanel === "detail") {
          refreshDetailPopout(rec.task_id);
        } else {
          refreshStatus();
        }
      }
    });

    // 日志标签切换
    el.logTabGroup.addEventListener("click", (evt) => {
      const btn = evt.target.closest("[data-log-tab]");
      if (!btn) return;
      state.activeLogTab = btn.getAttribute("data-log-tab") || "server";
      el.logTabGroup.querySelectorAll("[data-log-tab]").forEach((node) => {
        const active = node === btn;
        node.classList.toggle("active", active);
        node.setAttribute("aria-selected", active ? "true" : "false");
      });
      renderActiveLog(true);
    });

    // 日志关键字过滤
    el.logFilterInput.addEventListener("input", () => {
      state.logFilter = el.logFilterInput.value;
      el.btnClearLogFilter.classList.toggle("hidden", !state.logFilter);
      renderActiveLog(true);
    });
    el.btnClearLogFilter.addEventListener("click", () => {
      el.logFilterInput.value = "";
      state.logFilter = "";
      el.btnClearLogFilter.classList.add("hidden");
      renderActiveLog(true);
      el.logFilterInput.focus();
    });

    // 日志行数、自动滚底、复制与打开
    el.logLinesSelect.addEventListener("change", () => {
      state.logLines = Number(el.logLinesSelect.value) || 200;
      refreshLogs(true);
    });
    el.autoScrollToggle.addEventListener("change", () => {
      state.autoScroll = Boolean(el.autoScrollToggle.checked);
      if (state.autoScroll) {
        el.logViewport.scrollTop = el.logViewport.scrollHeight;
      }
    });
    el.btnCopyLog.addEventListener("click", () => {
      copyContent(getFilteredActiveLogText(), `${state.activeLogTab}.log 当前视图`);
    });
    el.btnOpenLogFile.addEventListener("click", async () => {
      const api = getApi();
      if (!api) return;
      const res = await api.open_log_file(state.activeLogTab);
      if (res && !res.ok) {
        showToast(res.message || "打开日志失败");
      }
    });

    // 确认弹窗按钮与遮罩点击
    el.btnModalCancel.addEventListener("click", () => closeConfirmModal(false));
    el.btnModalConfirm.addEventListener("click", () => closeConfirmModal(true));
    el.confirmModal.addEventListener("click", (evt) => {
      if (evt.target === el.confirmModal) closeConfirmModal(false);
    });

    // Esc 关闭弹窗或详情抽屉
    document.addEventListener("keydown", (evt) => {
      if (evt.key !== "Escape") return;
      if (!el.confirmModal.classList.contains("hidden")) {
        closeConfirmModal(false);
      } else if (!state.popoutPanel && !el.taskDetailDrawer.classList.contains("hidden")) {
        closeTaskDetail();
      }
    });
  }

  /* ========================================================================
     启动引导（支持主窗口模式与三类游离窗口模式）
     ======================================================================== */

  let started = false;

  async function bootstrap() {
    if (started) return;
    started = true;
    syncNativeTitlebarTheme();

    const api = getApi();
    if (!api) {
      setFeedback("未检测到 pywebview 桥接接口");
      return;
    }

    // 游离窗口模式：只拉取对应面板所需最小数据，低频轮询
    if (state.popoutPanel === "tasks") {
      await refreshStatus();
      window.setInterval(() => refreshStatus(), 3000);
      window.setInterval(() => tickLocalTimers(), 1000);
      return;
    }

    if (state.popoutPanel === "logs") {
      await refreshLogs(true);
      window.setInterval(() => refreshLogs(false), 2000);
      return;
    }

    if (state.popoutPanel === "detail") {
      await refreshDetailPopout(state.popoutTaskId);
      window.setInterval(() => refreshDetailPopout(state.popoutTaskId), 3000);
      return;
    }

    // 主窗口模式：立即将本地持久化的通知偏好同步给 Python 后端
    syncNotificationPrefsToBackend();

    try {
      const initData = await api.get_bootstrap();
      if (initData) {
        el.localEndpoint.textContent = `${initData.host || "127.0.0.1"}:${initData.port || 8765}`;
        if (initData.public_host) {
          el.funnelHost.textContent = initData.public_host;
          el.funnelHost.title = initData.public_base_url || initData.public_host;
        }
        if (initData.policy) {
          renderPolicy(initData.policy, 0);
        }
        if (Array.isArray(initData.popouts)) {
          setPopoutStateFromBackend(initData.popouts);
        }
      }
    } catch (_err) {
      // 由首次状态刷新兜底
    }

    await Promise.all([refreshStatus(), refreshLogs(true)]);
    refreshUsage(false);

    window.setInterval(() => refreshStatus(), 3000);
    window.setInterval(() => refreshLogs(false), 2000);
    window.setInterval(() => tickLocalTimers(), 1000);
  }

  document.addEventListener("DOMContentLoaded", () => {
    cacheDom();

    if (state.popoutPanel) {
      document.body.classList.add("popout-mode", `popout-${state.popoutPanel}`);
      if (state.popoutPanel === "tasks" && el.btnCloseTasksPane) {
        el.btnCloseTasksPane.title = "关闭独立窗口并停靠回主窗";
        el.btnCloseTasksPane.setAttribute("aria-label", "关闭独立窗口并停靠回主窗");
      } else if (state.popoutPanel === "logs" && el.btnCloseLogsPane) {
        el.btnCloseLogsPane.title = "关闭独立窗口并停靠回主窗";
        el.btnCloseLogsPane.setAttribute("aria-label", "关闭独立窗口并停靠回主窗");
      }
    }

    initTheme();
    applyDetailViewMode(safeStorageGet(DETAIL_VIEW_STORAGE_KEY, "pretty"), false);
    loadPanelVisibility();
    loadNotificationPrefs();
    renderNotificationControls();
    initSplitter();
    initDrawerResizer();
    applyWorkspaceLayout();
    bindEvents();

    if (getApi()) {
      bootstrap();
    } else {
      window.addEventListener("pywebviewready", bootstrap, { once: true });
      const poll = window.setInterval(() => {
        if (getApi()) {
          window.clearInterval(poll);
          bootstrap();
        }
      }, 80);
    }
  });
})();
