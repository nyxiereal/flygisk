(() => {
  "use strict";

  const REPORT_ENDPOINT = document.documentElement.dataset.reportSource === "module"
    ? "./report.json"
    : "/api/report";
  const FETCH_TIMEOUT_MS = 10000;

  const elements = {
    main: document.getElementById("report-main"),
    reloadButton: document.getElementById("reload-button"),
    retryButton: document.getElementById("retry-button"),
    statusDot: document.getElementById("status-dot"),
    statusText: document.getElementById("status-text"),
    statusMeta: document.getElementById("status-meta"),
    errorPanel: document.getElementById("error-panel"),
    errorMessage: document.getElementById("error-message"),
    heroNsPerCall: document.getElementById("hero-ns-per-call"),
    heroIterations: document.getElementById("hero-iterations"),
    heroElapsed: document.getElementById("hero-elapsed"),
    heroModule: document.getElementById("hero-module"),
    scopeBadge: document.getElementById("scope-badge"),
    moduleName: document.getElementById("field-module-name"),
    abiVersion: document.getElementById("field-abi-version"),
    scope: document.getElementById("field-scope"),
    platformOs: document.getElementById("field-platform-os"),
    platformArch: document.getElementById("field-platform-arch"),
    schemaVersion: document.getElementById("field-schema-version"),
    nsPerCall: document.getElementById("field-ns-per-call"),
    nsPerCallRaw: document.getElementById("field-ns-per-call-raw"),
    elapsed: document.getElementById("field-elapsed"),
    elapsedRaw: document.getElementById("field-elapsed-raw"),
    iterations: document.getElementById("field-iterations"),
    iterationsRaw: document.getElementById("field-iterations-raw"),
    checksum: document.getElementById("field-checksum"),
    pid: document.getElementById("field-pid"),
    pidRaw: document.getElementById("field-pid-raw"),
    rss: document.getElementById("field-rss"),
    rssRaw: document.getElementById("field-rss-raw"),
  };

  let hasLoadedReport = false;
  let activeController = null;

  function isPlainObject(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
  }

  function isNonEmptyString(value) {
    return typeof value === "string" && value.trim().length > 0;
  }

  function isNonNegativeInt(value) {
    return typeof value === "number" && Number.isInteger(value) && value >= 0;
  }

  function isNonNegativeFinite(value) {
    return typeof value === "number" && Number.isFinite(value) && value >= 0;
  }

  function validateReport(data) {
    if (!isPlainObject(data)) {
      throw new Error("Report payload must be a JSON object.");
    }

    if (data.schema_version !== 1) {
      throw new Error("Unsupported report schema_version: " + String(data.schema_version) + ".");
    }

    if (data.scope !== "explicit-process") {
      throw new Error("Unexpected report scope: " + String(data.scope) + ".");
    }

    if (!isPlainObject(data.module)) {
      throw new Error("Report is missing the module object.");
    }
    if (!isNonEmptyString(data.module.name)) {
      throw new Error("Report is missing module.name.");
    }
    if (!isNonNegativeInt(data.module.abi_version)) {
      throw new Error("Report field module.abi_version must be a non-negative integer.");
    }

    if (!isPlainObject(data.platform)) {
      throw new Error("Report is missing the platform object.");
    }
    if (!isNonEmptyString(data.platform.os) || !isNonEmptyString(data.platform.arch)) {
      throw new Error("Report is missing platform.os or platform.arch.");
    }

    if (!isPlainObject(data.benchmark)) {
      throw new Error("Report is missing the benchmark object.");
    }
    if (!isNonNegativeInt(data.benchmark.iterations)) {
      throw new Error("Report field benchmark.iterations must be a non-negative integer.");
    }
    if (!isNonNegativeFinite(data.benchmark.elapsed_ns)) {
      throw new Error("Report field benchmark.elapsed_ns must be a non-negative number.");
    }
    if (!isNonNegativeFinite(data.benchmark.ns_per_call)) {
      throw new Error("Report field benchmark.ns_per_call must be a non-negative number.");
    }
    if (!isNonEmptyString(data.benchmark.checksum)) {
      throw new Error("Report is missing benchmark.checksum.");
    }

    if (!isPlainObject(data.process)) {
      throw new Error("Report is missing the process object.");
    }
    if (!isNonNegativeInt(data.process.pid)) {
      throw new Error("Report field process.pid must be a non-negative integer.");
    }
    if (data.process.rss_bytes !== null && !isNonNegativeInt(data.process.rss_bytes)) {
      throw new Error("Report field process.rss_bytes must be a non-negative integer or null.");
    }

    return data;
  }

  function formatDurationNs(ns) {
    if (ns < 1000) {
      return Number.isInteger(ns) ? ns + " ns" : ns.toFixed(2) + " ns";
    }
    if (ns < 1000000) {
      return (ns / 1000).toFixed(2) + " \u00b5s";
    }
    if (ns < 1000000000) {
      return (ns / 1000000).toFixed(2) + " ms";
    }
    return (ns / 1000000000).toFixed(3) + " s";
  }

  function formatNsPerCall(ns) {
    if (ns === 0) {
      return "0 ns";
    }
    if (ns < 1) {
      return ns.toFixed(3) + " ns";
    }
    if (ns < 1000) {
      return ns.toFixed(2) + " ns";
    }
    if (ns < 1000000) {
      return (ns / 1000).toFixed(2) + " \u00b5s";
    }
    return (ns / 1000000).toFixed(2) + " ms";
  }

  function formatBytes(bytes) {
    if (bytes === null) {
      return "Unavailable";
    }
    if (bytes < 1024) {
      return bytes + " B";
    }
    if (bytes < 1024 * 1024) {
      return (bytes / 1024).toFixed(1) + " KiB";
    }
    if (bytes < 1024 * 1024 * 1024) {
      return (bytes / (1024 * 1024)).toFixed(2) + " MiB";
    }
    return (bytes / (1024 * 1024 * 1024)).toFixed(2) + " GiB";
  }

  function formatCount(value) {
    return value.toLocaleString("en-US");
  }

  function formatClockTime(date) {
    const pad = (n) => String(n).padStart(2, "0");
    return pad(date.getHours()) + ":" + pad(date.getMinutes()) + ":" + pad(date.getSeconds());
  }

  function setStatus(tone, text, meta) {
    elements.statusDot.dataset.tone = tone;
    elements.statusText.textContent = text;
    elements.statusMeta.textContent = meta || "";
  }

  function setButtonsDisabled(disabled) {
    elements.reloadButton.disabled = disabled;
    elements.retryButton.disabled = disabled;
  }

  function showError(message) {
    elements.errorMessage.textContent = message;
    elements.errorPanel.hidden = false;
  }

  function hideError() {
    elements.errorPanel.hidden = true;
    elements.errorMessage.textContent = "";
  }

  function renderReport(report) {
    const formattedPerCall = formatNsPerCall(report.benchmark.ns_per_call);
    const formattedElapsed = formatDurationNs(report.benchmark.elapsed_ns);
    const formattedIterations = formatCount(report.benchmark.iterations);

    elements.heroNsPerCall.textContent = formattedPerCall;
    elements.heroIterations.textContent = formattedIterations + " iterations";
    elements.heroElapsed.textContent = formattedElapsed;
    elements.heroModule.textContent =
      report.module.name + " on " + report.platform.os + "/" + report.platform.arch;

    elements.scopeBadge.textContent = report.scope;
    elements.moduleName.textContent = report.module.name;
    elements.abiVersion.textContent = "v" + String(report.module.abi_version);
    elements.scope.textContent = report.scope;
    elements.platformOs.textContent = report.platform.os;
    elements.platformArch.textContent = report.platform.arch;
    elements.schemaVersion.textContent = "v" + String(report.schema_version);

    elements.nsPerCall.textContent = formattedPerCall;
    elements.nsPerCallRaw.textContent = String(report.benchmark.ns_per_call);
    elements.elapsed.textContent = formattedElapsed;
    elements.elapsedRaw.textContent = String(report.benchmark.elapsed_ns) + " ns";
    elements.iterations.textContent = formattedIterations;
    elements.iterationsRaw.textContent = String(report.benchmark.iterations);
    elements.checksum.textContent = report.benchmark.checksum;

    elements.pid.textContent = String(report.process.pid);
    elements.pidRaw.textContent = String(report.process.pid);
    elements.rss.textContent = formatBytes(report.process.rss_bytes);
    elements.rssRaw.textContent =
      report.process.rss_bytes === null ? "null" : String(report.process.rss_bytes) + " bytes";

    elements.main.hidden = false;
    elements.main.dataset.state = "ready";
    elements.main.setAttribute("aria-busy", "false");
    hasLoadedReport = true;
  }

  async function loadReport() {
    const restoreFocus = document.activeElement === elements.retryButton ||
      document.activeElement === elements.reloadButton;
    if (activeController) {
      activeController.abort();
    }

    const controller = new AbortController();
    activeController = controller;
    let timedOut = false;
    const timeoutId = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, FETCH_TIMEOUT_MS);

    hideError();
    setButtonsDisabled(true);

    if (hasLoadedReport) {
      elements.main.setAttribute("aria-busy", "true");
      setStatus("loading", "Reloading saved report...", "Does not rerun module");
    } else {
      elements.main.hidden = false;
      elements.main.dataset.state = "loading";
      elements.main.setAttribute("aria-busy", "true");
      setStatus("loading", "Loading saved report...", "");
    }

    try {
      const response = await fetch(REPORT_ENDPOINT, {
        method: "GET",
        cache: "no-store",
        headers: {
          Accept: "application/json",
        },
        signal: controller.signal,
      });

      if (!response.ok) {
        const statusLabel = response.statusText
          ? response.status + " " + response.statusText
          : String(response.status);
        throw new Error("Reading the saved report failed with status " + statusLabel + ".");
      }

      let payload;
      try {
        payload = await response.json();
      } catch (_parseError) {
        throw new Error("The saved report is not valid JSON.");
      }

      const report = validateReport(payload);
      if (activeController !== controller) {
        return;
      }

      renderReport(report);
      setStatus(
        "ready",
        "Saved report loaded.",
        "Read at " + formatClockTime(new Date())
      );
    } catch (error) {
      if (activeController !== controller) {
        return;
      }

      const message = timedOut
        ? "Reading the saved report timed out after " + FETCH_TIMEOUT_MS / 1000 + " seconds."
        : error instanceof Error && error.message
          ? error.message
          : "Could not read the saved report.";

      showError(message);

      if (hasLoadedReport) {
        elements.main.setAttribute("aria-busy", "false");
        setStatus(
          "error",
          "Reload failed. Showing the previous report.",
          "Check the report source and retry"
        );
      } else {
        elements.main.hidden = true;
        elements.main.dataset.state = "error";
        elements.main.setAttribute("aria-busy", "false");
        setStatus("error", "Saved report unavailable.", "Retry to read the saved report");
      }
    } finally {
      window.clearTimeout(timeoutId);
      if (activeController === controller) {
        activeController = null;
        setButtonsDisabled(false);
        if (restoreFocus && (document.activeElement === document.body ||
            document.activeElement === elements.retryButton ||
            document.activeElement === elements.reloadButton)) {
          (elements.errorPanel.hidden ? elements.reloadButton : elements.retryButton).focus();
        }
      }
    }
  }

  elements.reloadButton.addEventListener("click", () => {
    loadReport();
  });

  elements.retryButton.addEventListener("click", () => {
    loadReport();
  });

  loadReport();
})();
