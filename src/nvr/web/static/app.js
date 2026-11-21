(() => {
  let csrfToken = null;
  let currentSegment = null;
  let camerasCache = [];

  const loginView = document.getElementById("login-view");
  const dashboardView = document.getElementById("dashboard-view");
  const loginForm = document.getElementById("login-form");
  const loginError = document.getElementById("login-error");
  const storageSummary = document.getElementById("storage-summary");
  const diskAlert = document.getElementById("disk-alert");
  const verifyBanner = document.getElementById("verify-banner");
  const camerasGrid = document.getElementById("cameras-grid");
  const filterCamera = document.getElementById("filter-camera");
  const filterPinned = document.getElementById("filter-pinned");
  const segmentsTbody = document.getElementById("segments-tbody");

  const playerSection = document.getElementById("player-section");
  const playerTitle = document.getElementById("player-title");
  const playerMeta = document.getElementById("player-meta");
  const videoPlayer = document.getElementById("video-player");
  const pinNoteInput = document.getElementById("pin-note-input");
  const btnTogglePin = document.getElementById("btn-toggle-pin");
  const btnDownloadClip = document.getElementById("btn-download-clip");
  const btnDeleteClip = document.getElementById("btn-delete-clip");

  function fmtBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
    if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
    return `${(bytes / 1024 ** 3).toFixed(2)} GiB`;
  }

  function fmtDuration(sec) {
    const s = Math.round(sec);
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return m > 0 ? `${m}m ${rem}s` : `${rem}s`;
  }

  async function apiFetch(url, options = {}) {
    const headers = Object.assign({}, options.headers || {});
    const method = (options.method || "GET").toUpperCase();
    if (["POST", "PUT", "DELETE", "PATCH"].includes(method) && csrfToken) {
      headers["X-NVR-CSRF"] = csrfToken;
    }
    if (options.body && typeof options.body === "string" && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    const resp = await fetch(url, Object.assign({}, options, { headers, credentials: "same-origin" }));
    if (resp.status === 401 && url !== "/api/auth/login") {
      showLogin();
      throw new Error("Session expired");
    }
    if (!resp.ok) {
      let msg = `HTTP ${resp.status}`;
      try {
        const data = await resp.json();
        if (data.detail) msg = data.detail;
      } catch (_) {}
      throw new Error(msg);
    }
    return resp.json();
  }

  function showLogin() {
    csrfToken = null;
    videoPlayer.removeAttribute("src");
    videoPlayer.load();
    dashboardView.classList.add("hidden");
    loginView.classList.remove("hidden");
  }

  function showDashboard() {
    loginView.classList.add("hidden");
    dashboardView.classList.remove("hidden");
  }

  function statusBadgeClass(st) {
    if (st === "recording") return "badge-ok";
    if (st === "paused_disk" || st === "error") return "badge-danger";
    return "badge-warn";
  }

  async function loadStatus() {
    const data = await apiFetch("/api/status");
    camerasCache = data.cameras || [];
    storageSummary.textContent =
      `Recorded: ${fmtBytes(data.storage.total_bytes)} (${data.storage.active_count} segments, ` +
      `${data.storage.pinned_count} pinned) · Disk free: ${fmtBytes(data.disk.free_bytes)}`;

    diskAlert.classList.toggle("hidden", !data.disk_paused);

    camerasGrid.innerHTML = "";
    const prevSelected = filterCamera.value;
    filterCamera.innerHTML = '<option value="">All cameras</option>';

    for (const cam of camerasCache) {
      const opt = document.createElement("option");
      opt.value = cam.id;
      opt.textContent = `${cam.name} (${cam.id})`;
      filterCamera.appendChild(opt);

      const card = document.createElement("div");
      card.className = "cam-card";

      const hdr = document.createElement("div");
      hdr.className = "cam-card-header";
      const title = document.createElement("strong");
      title.textContent = cam.name;
      const badge = document.createElement("span");
      badge.className = `badge ${statusBadgeClass(cam.status)}`;
      badge.textContent = cam.status;
      hdr.appendChild(title);
      hdr.appendChild(badge);
      card.appendChild(hdr);

      const details = document.createElement("div");
      details.className = "muted";
      details.textContent = `ID: ${cam.id} · ${cam.segment_count} clips · ${fmtBytes(cam.total_bytes)}`;
      card.appendChild(details);

      if (cam.last_frame_at) {
        const last = document.createElement("div");
        last.className = "muted";
        last.textContent = `Last frame: ${cam.last_frame_at.slice(0, 19).replace("T", " ")} UTC`;
        card.appendChild(last);
      }
      if (cam.last_error) {
        const err = document.createElement("div");
        err.className = "error-banner";
        err.textContent = cam.last_error;
        card.appendChild(err);
      }
      camerasGrid.appendChild(card);
    }

    filterCamera.value = prevSelected;
  }

  async function loadSegments() {
    const params = new URLSearchParams({ limit: "100" });
    if (filterCamera.value) params.set("camera_id", filterCamera.value);
    if (filterPinned.checked) params.set("pinned", "true");

    const data = await apiFetch(`/api/segments?${params.toString()}`);
    segmentsTbody.innerHTML = "";

    for (const seg of data.segments) {
      const tr = document.createElement("tr");

      const tdTime = document.createElement("td");
      tdTime.textContent = seg.started_at.slice(0, 19).replace("T", " ");
      tr.appendChild(tdTime);

      const tdCam = document.createElement("td");
      tdCam.textContent = seg.camera_id;
      tr.appendChild(tdCam);

      const tdDur = document.createElement("td");
      tdDur.textContent = fmtDuration(seg.duration_sec);
      tr.appendChild(tdDur);

      const tdSize = document.createElement("td");
      tdSize.textContent = fmtBytes(seg.ciphertext_size);
      tr.appendChild(tdSize);

      const tdStatus = document.createElement("td");
      const stBadge = document.createElement("span");
      stBadge.className = `badge ${seg.status === "active" ? "badge-ok" : "badge-warn"}`;
      stBadge.textContent = seg.status;
      tdStatus.appendChild(stBadge);
      tr.appendChild(tdStatus);

      const tdPin = document.createElement("td");
      tdPin.textContent = seg.pinned ? `Pinned${seg.pin_note ? `: ${seg.pin_note}` : ""}` : "—";
      tr.appendChild(tdPin);

      const tdActions = document.createElement("td");
      const playBtn = document.createElement("button");
      playBtn.textContent = "Play";
      playBtn.addEventListener("click", () => selectSegment(seg));
      tdActions.appendChild(playBtn);
      tr.appendChild(tdActions);

      segmentsTbody.appendChild(tr);
    }
  }

  function selectSegment(seg) {
    currentSegment = seg;
    playerSection.classList.remove("hidden");
    playerTitle.textContent = seg.segment_id;
    playerMeta.textContent =
      `${seg.camera_id} · ${seg.started_at.slice(0, 19).replace("T", " ")} UTC · ` +
      `${fmtDuration(seg.duration_sec)} · ${fmtBytes(seg.plaintext_size || seg.ciphertext_size)}`;
    pinNoteInput.value = seg.pin_note || "";
    btnTogglePin.textContent = seg.pinned ? "Unpin" : "Pin";
    btnDeleteClip.disabled = seg.pinned;
    btnDownloadClip.href = `/api/segments/${encodeURIComponent(seg.segment_id)}/download`;
    videoPlayer.src = `/api/segments/${encodeURIComponent(seg.segment_id)}/stream`;
    videoPlayer.load();
  }

  async function refreshAll() {
    await Promise.all([loadStatus(), loadSegments()]);
  }

  loginForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    loginError.classList.add("hidden");
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;
    try {
      const data = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username, password }),
      });
      csrfToken = data.csrf_token;
      document.getElementById("password").value = "";
      showDashboard();
      await refreshAll();
    } catch (err) {
      loginError.textContent = err.message;
      loginError.classList.remove("hidden");
    }
  });

  document.getElementById("btn-logout").addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch (_) {}
    showLogin();
  });

  document.getElementById("btn-refresh").addEventListener("click", () => {
    refreshAll().catch(console.error);
  });

  document.getElementById("btn-verify").addEventListener("click", async () => {
    verifyBanner.className = "banner";
    verifyBanner.textContent = "Verifying HMAC chain and AEAD segment checksums...";
    verifyBanner.classList.remove("hidden");
    try {
      const res = await apiFetch("/api/integrity/verify", {
        method: "POST",
        body: JSON.stringify({ deep: true }),
      });
      if (res.ok) {
        verifyBanner.className = "banner ok";
        verifyBanner.textContent =
          `Integrity OK: checked ${res.cameras_checked} camera chains, ` +
          `${res.segments_checked} records (${res.pruned_tombstones_checked} pruned tombstones).`;
      } else {
        verifyBanner.className = "banner err";
        verifyBanner.textContent = `Integrity FAILED (${res.errors.length} errors): ${res.errors.join("; ")}`;
      }
    } catch (err) {
      verifyBanner.className = "banner err";
      verifyBanner.textContent = `Verification error: ${err.message}`;
    }
  });

  document.getElementById("btn-prune").addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/retention/prune", {
        method: "POST",
        body: JSON.stringify({ dry_run: false }),
      });
      verifyBanner.className = "banner ok";
      verifyBanner.textContent =
        `Retention complete: pruned ${res.pruned_count} segments (${fmtBytes(res.freed_bytes)} freed).`;
      verifyBanner.classList.remove("hidden");
      await refreshAll();
    } catch (err) {
      verifyBanner.className = "banner err";
      verifyBanner.textContent = `Retention failed: ${err.message}`;
      verifyBanner.classList.remove("hidden");
    }
  });

  btnTogglePin.addEventListener("click", async () => {
    if (!currentSegment) return;
    try {
      const updated = await apiFetch(
        `/api/segments/${encodeURIComponent(currentSegment.segment_id)}/pin`,
        {
          method: "POST",
          body: JSON.stringify({
            pinned: !currentSegment.pinned,
            note: pinNoteInput.value.trim() || null,
          }),
        }
      );
      selectSegment(updated);
      await refreshAll();
    } catch (err) {
      alert(err.message);
    }
  });

  btnDeleteClip.addEventListener("click", async () => {
    if (!currentSegment || currentSegment.pinned) return;
    try {
      await apiFetch(`/api/segments/${encodeURIComponent(currentSegment.segment_id)}`, {
        method: "DELETE",
      });
      currentSegment = null;
      playerSection.classList.add("hidden");
      videoPlayer.removeAttribute("src");
      videoPlayer.load();
      await refreshAll();
    } catch (err) {
      alert(err.message);
    }
  });

  filterCamera.addEventListener("change", () => loadSegments().catch(console.error));
  filterPinned.addEventListener("change", () => loadSegments().catch(console.error));

  // Bootstrap session check
  apiFetch("/api/auth/me")
    .then(async (me) => {
      csrfToken = me.csrf_token;
      showDashboard();
      await refreshAll();
    })
    .catch(() => showLogin());
})();
