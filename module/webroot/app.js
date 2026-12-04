(() => {
  const CTL = "/data/adb/modules/flygisk/bin/flygiskd";
  let cbSeq = 0;
  let ctlQueue = Promise.resolve();

  const state = {
    status: null,
    config: null,
    modules: [],
    apps: [],
    policies: {},
    mounts: [],
    logs: "",
    activeTab: "runtime",
  };

  const CONFIG_META = [
    {
      key: "self_unload",
      label: "Self-unload runtime",
      desc: "Unload libflygisk.so from child processes when no module remains active.",
    },
    {
      key: "restore_plt",
      label: "Restore PLT slots",
      desc: "Restore libandroid_runtime.so GOT entries and RELRO permissions in children.",
    },
    {
      key: "restore_jni",
      label: "Restore Zygote JNI",
      desc: "Restore original nativeForkAndSpecialize pointers in child processes.",
    },
    {
      key: "strict_umount",
      label: "Userspace namespace umount",
      desc: "Unshare mount namespace and detach module mounts on denylisted apps.",
    },
    {
      key: "auto_mount_fallback",
      label: "Fallback module mounter",
      desc: "Apply module system trees when no other KernelSU metamodule is active.",
    },
    {
      key: "init_attach",
      label: "Native init attachment",
      desc: "Attach to matching init-spawned native services declared in zn_modules.txt.",
    },
    {
      key: "debug_log",
      label: "Verbose diagnostics",
      desc: "Write detailed specialization events to /data/adb/flygisk/flygisk.log.",
    },
  ];

  function ksuExec(cmd) {
    return new Promise((resolve, reject) => {
      if (typeof window.ksu === "undefined" || typeof window.ksu.exec !== "function") {
        reject(new Error("KowSU/KernelSU WebUI bridge (window.ksu.exec) is not available."));
        return;
      }
      const cbName = "__flygisk_cb_" + (++cbSeq) + "_" + Date.now();
      window[cbName] = (errno, stdout, stderr) => {
        try {
          delete window[cbName];
        } catch (_) {
          window[cbName] = undefined;
        }
        resolve({ errno: Number(errno), stdout: stdout || "", stderr: stderr || "" });
      };
      try {
        window.ksu.exec(cmd, "{}", cbName);
      } catch (err) {
        delete window[cbName];
        reject(err);
      }
    });
  }

  function shQuote(arg) {
    return "'" + String(arg).replace(/'/g, "'\\''") + "'";
  }

  function ctlJson(args) {
    const result = ctlQueue.then(() => runCtlJson(args));
    ctlQueue = result.catch(() => {});
    return result;
  }

  async function runCtlJson(args) {
    const cmd = [CTL, "ctl", ...args].map(shQuote).join(" ");
    const res = await ksuExec(cmd);
    const out = res.stdout.trim();
    let parsed = null;
    if (out) {
      try {
        parsed = JSON.parse(out);
      } catch (_) {
        throw new Error("Invalid JSON from flygiskd: " + out.slice(0, 160));
      }
    }
    if (res.errno !== 0) {
      const msg = (parsed && parsed.error) || res.stderr.trim() || ("flygiskd exited with code " + res.errno);
      throw new Error(msg);
    }
    if (!parsed) {
      throw new Error(res.stderr.trim() || "Empty response from flygiskd ctl");
    }
    if (parsed.error) {
      throw new Error(String(parsed.error));
    }
    return parsed;
  }

  async function listInstalledPackages() {
    if (typeof window.ksu !== "undefined" && typeof window.ksu.listPackages === "function") {
      try {
        const raw = window.ksu.listPackages("all");
        const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
        if (Array.isArray(parsed) && parsed.length > 0) {
          return parsed.sort();
        }
      } catch (_) {}
    }
    const res = await ksuExec("pm list packages");
    return res.stdout
      .split(/\r?\n/)
      .map((line) => line.replace(/^package:/, "").trim())
      .filter(Boolean)
      .sort();
  }

  function showBanner(msg, kind) {
    const el = document.getElementById("banner");
    el.textContent = msg;
    el.className = "banner" + (kind ? " " + kind : "");
  }

  function clearBanner() {
    const el = document.getElementById("banner");
    el.className = "banner hidden";
    el.textContent = "";
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderRuntime() {
    const s = state.status;
    const badge = document.getElementById("daemon-badge");
    const meta = document.getElementById("header-meta");
    if (!s) {
      badge.textContent = "Unavailable";
      badge.className = "status-tag err";
      meta.textContent = "Status unavailable";
      document.getElementById("runtime-grid").innerHTML = `<div class="empty">Status unavailable. Refresh to try again.</div>`;
      document.getElementById("stats-grid").innerHTML = `<div class="empty">Telemetry unavailable.</div>`;
      document.getElementById("config-list").innerHTML = `<div class="empty">Configuration unavailable.</div>`;
      document.getElementById("mount-engine-note").textContent = "Mount engine status is unavailable. NoMount uses VFS rules, so zero bind mounts does not confirm whether it is active.";
      return;
    }

    const running = Boolean(s.daemon_running);
    badge.textContent = running ? "Active" : "Offline";
    badge.className = "status-tag " + (running ? "ok" : "err");
    const api = s.capabilities;
    meta.textContent = "Zygisk API " + (api ? api.zygisk_api_min + " to " + api.zygisk_api_max : "v4/v5") + " · " + (running && s.daemon_pid ? "Daemon PID " + s.daemon_pid : "Daemon stopped");

    const z64 = s.zygote64_pid ? "PID " + s.zygote64_pid : "waiting";
    const z32 = s.zygote32_pid ? "PID " + s.zygote32_pid : "waiting";
    const rootNames = { kernelsu: "KernelSU / KowSU", apatch: "APatch", magisk: "Magisk" };
    const rootName = rootNames[s.root_manager] || (s.ksu_version ? "KernelSU / KowSU" : "Not detected");
    const ksuText = s.root_version || s.ksu_version ? "v" + (s.root_version || s.ksu_version) : "not detected";
    document.getElementById("btn-sync-umount").disabled = !s.ksu_version;
    const metaText = s.active_metamodule || "None";
    const mountModes = {
      nomount: "NoMount",
      nomount_unavailable: "NoMount unavailable",
      coexist: "External metamodule",
      disabled: "Disabled",
      fallback: "Bind mount fallback",
      magisk: "Magisk",
      apatch: "APatch",
    };
    const mountMode = mountModes[s.mount_mode] || s.mount_mode || "Not reported";
    const nomount = s.nomount;
    const guard = s.boot_guard;
    const bootState = !guard ? "Not reported" : guard.safe_mode ? "Safe mode" : guard.pending ? "Checking boot" : guard.ready ? "Ready" : "Awaiting startup";
    const bootDetail = !guard ? "Boot protection status is unavailable." : guard.reason || "Failed boots " + guard.failures + " · Startup attempts " + guard.attempts;
    let nomountText = "Not reported";
    let nomountDetail = "The daemon did not report NoMount status.";
    if (nomount) {
      nomountText = nomount.active ? "Active"
        : !nomount.installed ? "Not installed"
        : !nomount.enabled ? "Disabled"
        : !nomount.available ? "Unavailable" : "Inactive";
      nomountDetail = [
        nomount.version ? "Version " + nomount.version : "",
        "Module " + (!nomount.installed ? "not installed" : nomount.enabled ? "enabled" : "disabled"),
        "Backend " + (nomount.available ? "available" : "unavailable"),
        nomount.error || "",
      ].filter(Boolean).join(" · ");
    }
    document.getElementById("mount-engine-note").textContent = "Mount engine: " + mountMode + ". NoMount uses VFS rules. Zero bind mounts does not mean NoMount is inactive. Check its reported state in Runtime.";

    document.getElementById("runtime-grid").innerHTML = `
      <div class="kv">
        <span class="k">Zygote 64</span>
        <span class="v">${escapeHtml(z64)}</span>
        <span class="sub">${s.zygote64_injected ? "injected" : "not injected"}</span>
      </div>
      <div class="kv">
        <span class="k">Zygote 32</span>
        <span class="v">${escapeHtml(z32)}</span>
        <span class="sub">${s.zygote32_injected ? "injected" : "not injected"}</span>
      </div>
      <div class="kv">
        <span class="k">Root manager</span>
        <span class="v">${escapeHtml(ksuText)}</span>
        <span class="sub">${escapeHtml(rootName)}${s.root_error ? " · " + escapeHtml(s.root_error) : ""}</span>
      </div>
      <div class="kv">
        <span class="k">Metamodule</span>
        <span class="v">${escapeHtml(metaText)}</span>
        <span class="sub">Mount engine: ${escapeHtml(mountMode)}</span>
      </div>
      <div class="kv full-row">
        <span class="k">NoMount</span>
        <span class="v">${escapeHtml(nomountText)}</span>
        <span class="sub">${escapeHtml(nomountDetail)}</span>
      </div>
      <div class="kv full-row">
        <span class="k">Boot protection</span>
        <span class="v">${escapeHtml(bootState)}</span>
        <span class="sub">${escapeHtml(bootDetail)}</span>
      </div>
    `;

    document.getElementById("stats-grid").innerHTML = `
      <div class="kv">
        <span class="k">Apps specialized</span>
        <span class="v">${Number(s.apps_specialized || 0)}</span>
        <span class="sub">system_server: ${Number(s.server_specialized || 0)}</span>
      </div>
      <div class="kv">
        <span class="k">Self-unloaded</span>
        <span class="v">${Number(s.apps_self_unloaded || 0)}</span>
        <span class="sub">clean child address space</span>
      </div>
      <div class="kv">
        <span class="k">Namespace umounts</span>
        <span class="v">${Number(s.apps_umounted || 0)}</span>
        <span class="sub">userspace detached</span>
      </div>
      <div class="kv">
        <span class="k">Zygisk modules</span>
        <span class="v">${Number(s.zygisk_modules_enabled || 0)} / ${Number(s.zygisk_modules_total || 0)}</span>
        <span class="sub">companion64 ${s.companion64_ready ? "up" : "down"} / 32 ${s.companion32_ready ? "up" : "down"}</span>
      </div>
    `;

    renderConfig();
  }

  function renderConfig() {
    const cfg = state.config || {};
    const list = document.getElementById("config-list");
    list.innerHTML = CONFIG_META.map((item) => {
      const on = Boolean(cfg[item.key]);
      return `
        <div class="row">
          <div class="row-main">
            <div class="row-title">${escapeHtml(item.label)}</div>
            <div class="row-meta" id="config-${item.key}-description">${escapeHtml(item.desc)}</div>
          </div>
          <button class="toggle ${on ? "on" : ""}" data-cfg-key="${escapeHtml(item.key)}" data-cfg-val="${on ? "0" : "1"}" type="button" role="switch" aria-checked="${on}" aria-label="${escapeHtml(item.label)}" aria-describedby="config-${item.key}-description">
            <span class="switch-handle" aria-hidden="true"></span>
          </button>
        </div>
      `;
    }).join("");
  }

  function renderModules() {
    const mods = state.modules || [];
    document.getElementById("modules-count").textContent = mods.length + " modules";
    const list = document.getElementById("modules-list");
    if (!mods.length) {
      list.innerHTML = `<div class="empty">No modules found in /data/adb/modules.</div>`;
      return;
    }
    list.innerHTML = mods.map((m) => {
      const badges = [];
      if (m.has_arm64) badges.push(`<span class="badge ok">arm64-v8a</span>`);
      if (m.has_arm32) badges.push(`<span class="badge ok">armeabi-v7a</span>`);
      if (m.has_native) badges.push(`<span class="badge ok">ZN native</span>`);
      if (m.has_system) badges.push(`<span class="badge accent">system mount</span>`);
      if (m.metamodule) badges.push(`<span class="badge accent">metamodule</span>`);
      if (!m.enabled) badges.push(`<span class="badge err">disabled in KSU</span>`);
      if (!m.has_arm64 && !m.has_arm32 && !m.has_native) badges.push(`<span class="badge">non-zygisk</span>`);

      const canToggle = Boolean(m.has_arm64 || m.has_arm32 || m.has_native);
      const zygOn = Boolean(m.zygisk_enabled);
      return `
        <div class="row">
          <div class="row-main">
            <div class="row-title">${escapeHtml(m.name || m.id)} <span class="muted">${escapeHtml(m.version || "")}</span></div>
            <div class="row-meta">${escapeHtml(m.id)}${m.author ? "  |  " + escapeHtml(m.author) : ""}</div>
            <div class="badges">${badges.join("")}</div>
          </div>
          ${
            canToggle
              ? `<button class="toggle ${zygOn ? "on" : ""}" data-mod-id="${escapeHtml(m.id)}" data-mod-next="${zygOn ? "off" : "on"}" type="button" role="switch" aria-checked="${zygOn}" aria-label="Module loading for ${escapeHtml(m.name || m.id)}"><span class="switch-handle" aria-hidden="true"></span></button>`
              : `<span class="badge">N/A</span>`
          }
        </div>
      `;
    }).join("");
  }

  function renderApps() {
    const query = (document.getElementById("app-search").value || "").trim().toLowerCase();
    const filter = document.getElementById("app-filter").value;
    const pkgs = state.apps.filter((pkg) => {
      if (query && !pkg.toLowerCase().includes(query)) return false;
      const pol = state.policies[pkg] || "auto";
      if (filter === "custom") return pol !== "auto";
      if (filter !== "all") return pol === filter;
      return true;
    });

    document.getElementById("apps-count").textContent = pkgs.length + " / " + state.apps.length + " packages";
    const list = document.getElementById("apps-list");
    if (!pkgs.length) {
      list.innerHTML = `<div class="empty">No packages match the current filter.</div>`;
      return;
    }

    const visible = pkgs.slice(0, 150);
    list.innerHTML = visible.map((pkg) => {
      const pol = state.policies[pkg] || "auto";
      return `
        <div class="row">
          <div class="row-main">
            <div class="row-title">${escapeHtml(pkg)}</div>
            <div class="row-meta">policy: ${escapeHtml(pol)}</div>
          </div>
          <select class="select app-policy-select" data-pkg="${escapeHtml(pkg)}" aria-label="Policy for ${escapeHtml(pkg)}">
            <option value="auto" ${pol === "auto" ? "selected" : ""}>Automatic</option>
            <option value="umount" ${pol === "umount" ? "selected" : ""}>Umount</option>
            <option value="stealth_skip" ${pol === "stealth_skip" ? "selected" : ""}>Stealth skip</option>
            <option value="allow" ${pol === "allow" ? "selected" : ""}>Allow</option>
          </select>
        </div>
      `;
    }).join("");
  }

  function renderMounts() {
    const mounts = state.mounts || [];
    document.getElementById("mounts-count").textContent = mounts.length + " mounts";
    const list = document.getElementById("mounts-list");
    if (!mounts.length) {
      list.innerHTML = `<div class="empty">No module mount points detected in /proc/1/mountinfo.</div>`;
    } else {
      list.innerHTML = mounts.map((m) => `
        <div class="row">
          <div class="row-main">
            <div class="row-title">${escapeHtml(m.mount_point)}</div>
            <div class="row-meta">${escapeHtml(m.fstype)}  |  source: ${escapeHtml(m.source)}  |  root: ${escapeHtml(m.root)}</div>
          </div>
        </div>
      `).join("");
    }
    document.getElementById("log-box").textContent = state.logs || "(empty)";
  }

  async function refreshAll() {
    clearBanner();
    const loading = document.querySelectorAll("#runtime-grid, #stats-grid, #config-list, #modules-list, #apps-list, #mounts-list, #log-box");
    loading.forEach((el) => el.setAttribute("aria-busy", "true"));
    try {
      const [status, cfg, mods, appsPolicy, mounts, logs] = await Promise.all([
        ctlJson(["status"]),
        ctlJson(["config-get"]),
        ctlJson(["modules"]),
        ctlJson(["apps"]),
        ctlJson(["mounts"]),
        ctlJson(["logs", "120"]),
      ]);
      state.status = status;
      state.config = cfg;
      state.modules = mods.modules || [];
      state.policies = appsPolicy.policies || {};
      state.mounts = mounts.mounts || [];
      state.logs = logs.log || "";

      renderRuntime();
      renderModules();
      renderMounts();

      if (!state.apps.length) {
        try {
          state.apps = await listInstalledPackages();
        } catch (_) {
          state.apps = Object.keys(state.policies).sort();
        }
      }
      renderApps();
      return true;
    } catch (err) {
      state.status = null;
      showBanner(err.message || String(err), "err");
      renderRuntime();
      if (!state.config) {
        ["modules", "apps", "mounts"].forEach((section) => {
          document.getElementById(section + "-count").textContent = "Unavailable";
          document.getElementById(section + "-list").innerHTML = `<div class="empty">Data unavailable. Refresh to try again.</div>`;
        });
        document.getElementById("log-box").textContent = "Log unavailable. Reload the log to try again.";
      }
      return false;
    } finally {
      loading.forEach((el) => el.setAttribute("aria-busy", "false"));
    }
  }

  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      state.activeTab = target;
      document.querySelectorAll(".tab").forEach((t) => {
        const active = t.dataset.tab === target;
        t.classList.toggle("active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
        t.tabIndex = active ? 0 : -1;
      });
      document.querySelectorAll(".panel").forEach((p) => {
        p.classList.toggle("hidden", p.id !== "tab-" + target);
      });
      window.scrollTo(0, 0);
    });
    btn.addEventListener("keydown", (ev) => {
      const tabs = Array.from(document.querySelectorAll(".tab"));
      const index = tabs.indexOf(btn);
      let next;
      if (ev.key === "ArrowRight") next = (index + 1) % tabs.length;
      else if (ev.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
      else if (ev.key === "Home") next = 0;
      else if (ev.key === "End") next = tabs.length - 1;
      else return;
      ev.preventDefault();
      tabs[next].focus();
      tabs[next].click();
    });
  });

  document.getElementById("btn-refresh").addEventListener("click", refreshAll);

  document.getElementById("btn-reload").addEventListener("click", async () => {
    try {
      await ctlJson(["reload"]);
      if (await refreshAll()) {
        showBanner("Configuration and module list reloaded.", "ok");
      }
    } catch (err) {
      showBanner(err.message, "err");
    }
  });

  document.getElementById("btn-sync-umount").addEventListener("click", async () => {
    try {
      const res = await ctlJson(["sync-umount"]);
      if (await refreshAll()) {
        showBanner("Synced " + (res.synced || 0) + " mount points with KernelSU umount list.", "ok");
      }
    } catch (err) {
      showBanner(err.message, "err");
    }
  });

  document.getElementById("btn-refresh-logs").addEventListener("click", async () => {
    try {
      const res = await ctlJson(["logs", "120"]);
      state.logs = res.log || "";
      renderMounts();
    } catch (err) {
      showBanner(err.message, "err");
    }
  });

  document.getElementById("config-list").addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-cfg-key]");
    if (!btn) return;
    btn.disabled = true;
    try {
      await ctlJson(["config-set", btn.dataset.cfgKey, btn.dataset.cfgVal]);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("modules-list").addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-mod-id]");
    if (!btn) return;
    btn.disabled = true;
    try {
      await ctlJson(["module-toggle", btn.dataset.modId, btn.dataset.modNext]);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, "err");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("apps-list").addEventListener("change", async (ev) => {
    const sel = ev.target.closest(".app-policy-select");
    if (!sel) return;
    sel.disabled = true;
    try {
      await ctlJson(["app-policy", sel.dataset.pkg, sel.value]);
      state.policies[sel.dataset.pkg] = sel.value;
      if (sel.value === "auto") delete state.policies[sel.dataset.pkg];
      renderApps();
      showBanner("Updated policy for " + sel.dataset.pkg + " to " + sel.value + ".", "ok");
    } catch (err) {
      showBanner(err.message, "err");
    } finally {
      sel.disabled = false;
    }
  });

  document.getElementById("app-search").addEventListener("input", renderApps);
  document.getElementById("app-filter").addEventListener("change", renderApps);

  refreshAll();
})();
