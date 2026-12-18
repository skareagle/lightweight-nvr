(() => {
  const PAGE_SIZE = 50;
  let csrfToken = null;
  let currentSegment = null;
  let loadedSegments = [];
  let currentPlaybackRate = 1;
  let camerasCache = [];
  let liveEnabled = false;
  let renderedLiveKey = "";
  let currentOffset = 0;

  const loginView = document.getElementById("login-view");
  const dashboardView = document.getElementById("dashboard-view");
  const loginForm = document.getElementById("login-form");
  const loginError = document.getElementById("login-error");
  const storageSummary = document.getElementById("storage-summary");
  const diskAlert = document.getElementById("disk-alert");
  const verifyBanner = document.getElementById("verify-banner");
  const camerasGrid = document.getElementById("cameras-grid");
  const btnShowAddCamera = document.getElementById("btn-show-add-camera");
  const addCameraCard = document.getElementById("add-camera-card");
  const addCameraForm = document.getElementById("add-camera-form");
  const camPreset = document.getElementById("cam-preset");
  const camName = document.getElementById("cam-name");
  const camHostGroup = document.getElementById("cam-host-group");
  const camHost = document.getElementById("cam-host");
  const camUrlPreview = document.getElementById("cam-url-preview");
  const camRtspUrlGroup = document.getElementById("cam-rtsp-url-group");
  const camRtspUrl = document.getElementById("cam-rtsp-url");
  const camUsername = document.getElementById("cam-username");
  const camPassword = document.getElementById("cam-password");
  const camAudioMode = document.getElementById("cam-audio-mode");
  const camSegmentSeconds = document.getElementById("cam-segment-seconds");
  const addCameraStatus = document.getElementById("add-camera-status");
  const btnTestCamera = document.getElementById("btn-test-camera");
  const btnSaveCamera = document.getElementById("btn-save-camera");
  const btnCancelAddCamera = document.getElementById("btn-cancel-add-camera");
  const liveGrid = document.getElementById("live-grid");
  const btnToggleLive = document.getElementById("btn-toggle-live");
  const segmentsSection = document.getElementById("segments-section");
  const cameraFilterPills = document.getElementById("camera-filter-pills");
  const filterCamera = document.getElementById("filter-camera");
  const filterMotion = document.getElementById("filter-motion");
  const filterPinned = document.getElementById("filter-pinned");
  const filterSince = document.getElementById("filter-since");
  const filterUntil = document.getElementById("filter-until");
  const btnClearDates = document.getElementById("btn-clear-dates");
  const segmentsTbody = document.getElementById("segments-tbody");
  const segmentsPageInfo = document.getElementById("segments-page-info");
  const btnPrevPage = document.getElementById("btn-prev-page");
  const btnNextPage = document.getElementById("btn-next-page");

  const playerSection = document.getElementById("player-section");
  const playerTitle = document.getElementById("player-title");
  const playerMeta = document.getElementById("player-meta");
  const videoPlayer = document.getElementById("video-player");
  const motionJumps = document.getElementById("motion-jumps");
  const playerAutonext = document.getElementById("player-autonext");
  const speedButtons = Array.from(document.querySelectorAll("[data-speed]"));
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

  function fmtMotionOffset(sec) {
    const total = Math.max(0, Math.floor(Number(sec) || 0));
    const m = Math.floor(total / 60);
    const rem = total % 60;
    return `${m}:${String(rem).padStart(2, "0")}`;
  }

  function fmtLocalTime(isoStr) {
    if (!isoStr) return "—";
    const d = new Date(isoStr);
    if (Number.isNaN(d.getTime())) return String(isoStr);
    return d.toLocaleString(undefined, {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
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

  function stopAllLiveStreams() {
    for (const img of liveGrid.querySelectorAll("img.live-img")) {
      img.removeAttribute("src");
      delete img.dataset.streaming;
      img.classList.add("hidden");
    }
    for (const ph of liveGrid.querySelectorAll(".live-placeholder")) {
      ph.textContent = liveEnabled ? "Connecting live feed..." : "Live view paused — click Start Live";
      ph.classList.remove("hidden");
    }
    for (const b of liveGrid.querySelectorAll(".live-badge")) {
      b.className = "badge live-badge badge-warn";
      b.textContent = "PAUSED";
    }
  }

  function syncLiveStreams() {
    btnToggleLive.textContent = liveEnabled ? "Pause Live" : "Start Live";
    const shouldStream = Boolean(csrfToken) && liveEnabled && !document.hidden;
    if (!shouldStream) {
      stopAllLiveStreams();
      return;
    }
    for (const tile of liveGrid.querySelectorAll(".live-tile")) {
      const camId = tile.dataset.cameraId;
      const img = tile.querySelector("img.live-img");
      const ph = tile.querySelector(".live-placeholder");
      const badge = tile.querySelector(".live-badge");
      if (!img || !camId) continue;
      if (img.dataset.streaming !== "1") {
        ph.textContent = "Connecting live feed...";
        ph.classList.remove("hidden");
        img.dataset.streaming = "1";
        img.src = `/api/cameras/${encodeURIComponent(camId)}/live.mjpeg?t=${Date.now()}`;
      }
      if (badge) {
        badge.className = "badge live-badge badge-ok";
        badge.textContent = "LIVE";
      }
    }
  }

  function renderLiveGrid() {
    const enabledCams = camerasCache.filter((c) => c.enabled);
    const key = enabledCams.map((c) => `${c.id}:${c.name}:${cameraColorClass(c.id)}`).join("|");
    if (key !== renderedLiveKey) {
      stopAllLiveStreams();
      liveGrid.innerHTML = "";
      renderedLiveKey = key;

      if (enabledCams.length === 0) {
        const empty = document.createElement("div");
        empty.className = "muted";
        empty.textContent = "No enabled cameras configured.";
        liveGrid.appendChild(empty);
        return;
      }

      for (const cam of enabledCams) {
        const tile = document.createElement("div");
        tile.className = "live-tile";
        tile.dataset.cameraId = cam.id;

        const hdr = document.createElement("div");
        hdr.className = "live-tile-header";
        const title = document.createElement("span");
        title.className = `cam-pill ${cameraColorClass(cam.id)}`;
        title.textContent = cam.name;

        const actions = document.createElement("div");
        actions.className = "live-tile-actions";
        const badge = document.createElement("span");
        badge.className = "badge live-badge badge-warn";
        badge.textContent = "PAUSED";

        const expandBtn = document.createElement("button");
        expandBtn.textContent = "Expand";
        expandBtn.addEventListener("click", () => {
          tile.classList.toggle("expanded");
          expandBtn.textContent = tile.classList.contains("expanded") ? "Shrink" : "Expand";
        });

        const fsBtn = document.createElement("button");
        fsBtn.textContent = "Fullscreen";
        fsBtn.addEventListener("click", () => {
          const wrap = tile.querySelector(".live-frame-wrap");
          if (document.fullscreenElement) {
            document.exitFullscreen().catch(() => {});
          } else if (wrap && wrap.requestFullscreen) {
            wrap.requestFullscreen().catch(() => {});
          }
        });

        actions.appendChild(badge);
        actions.appendChild(expandBtn);
        actions.appendChild(fsBtn);
        hdr.appendChild(title);
        hdr.appendChild(actions);
        tile.appendChild(hdr);

        const wrap = document.createElement("div");
        wrap.className = "live-frame-wrap";
        const ph = document.createElement("div");
        ph.className = "live-placeholder";
        ph.textContent = "Live view paused — click Start Live";

        const img = document.createElement("img");
        img.className = "live-img hidden";
        img.alt = `${cam.name} live stream`;
        img.addEventListener("load", () => {
          ph.classList.add("hidden");
          img.classList.remove("hidden");
        });
        img.addEventListener("error", () => {
          delete img.dataset.streaming;
          img.classList.add("hidden");
          ph.textContent = "Stream unavailable — click Refresh or Resume Live";
          ph.classList.remove("hidden");
        });
        img.addEventListener("click", () => {
          tile.classList.toggle("expanded");
          expandBtn.textContent = tile.classList.contains("expanded") ? "Shrink" : "Expand";
        });

        wrap.appendChild(ph);
        wrap.appendChild(img);
        tile.appendChild(wrap);
        liveGrid.appendChild(tile);
      }
    }
    syncLiveStreams();
  }

  function showLogin() {
    csrfToken = null;
    currentSegment = null;
    loadedSegments = [];
    stopAllLiveStreams();
    videoPlayer.removeAttribute("src");
    videoPlayer.load();
    playerSection.classList.add("hidden");
    motionJumps.innerHTML = "";
    motionJumps.classList.add("hidden");
    if (cameraFilterPills) {
      cameraFilterPills.innerHTML = "";
      cameraFilterPills.classList.remove("has-active-camera");
    }
    closeAddCameraForm();
    updatePlayingRowHighlight();
    dashboardView.classList.add("hidden");
    loginView.classList.remove("hidden");
  }

  function formatCameraHostPort(rawHost) {
    if (rawHost.startsWith("[")) {
      return /\]:\d+$/.test(rawHost) ? rawHost : `${rawHost}:554`;
    }
    return /:\d+$/.test(rawHost) ? rawHost : `${rawHost}:554`;
  }

  function buildPresetRtspUrl(preset, rawHost) {
    const streamPath = preset === "tapo_sub" ? "stream2" : "stream1";
    const host = (rawHost || "").trim();
    if (!host) {
      return `rtsp://<host>:554/${streamPath}`;
    }
    return `rtsp://${formatCameraHostPort(host)}/${streamPath}`;
  }

  function syncPresetFields(applyPresetDefaults = false) {
    if (!camPreset) return;
    const preset = camPreset.value;
    const isCustom = preset === "custom";
    if (camHostGroup) camHostGroup.classList.toggle("hidden", isCustom);
    if (camRtspUrlGroup) camRtspUrlGroup.classList.toggle("hidden", !isCustom);
    if (!isCustom) {
      if (applyPresetDefaults && camAudioMode) {
        camAudioMode.value = "aac";
      }
      if (camUrlPreview) {
        camUrlPreview.textContent = buildPresetRtspUrl(preset, camHost ? camHost.value : "");
      }
    } else if (applyPresetDefaults && camRtspUrl && !camRtspUrl.value.trim() && camHost && camHost.value.trim()) {
      camRtspUrl.value = buildPresetRtspUrl("tapo_main", camHost.value);
    }
  }

  function setAddCameraStatus(kind, message) {
    if (!addCameraStatus) return;
    if (!message) {
      addCameraStatus.textContent = "";
      addCameraStatus.className = "banner add-camera-status hidden";
      return;
    }
    const cls = kind === "ok" ? "banner ok add-camera-status" : kind === "err" ? "banner err add-camera-status" : "banner add-camera-status";
    addCameraStatus.className = cls;
    addCameraStatus.textContent = message;
  }

  function resetAddCameraForm() {
    if (addCameraForm) {
      addCameraForm.reset();
    }
    if (camPassword) {
      camPassword.value = "";
    }
    if (camPreset) {
      camPreset.value = "tapo_main";
    }
    if (camAudioMode) {
      camAudioMode.value = "aac";
    }
    if (camSegmentSeconds) {
      camSegmentSeconds.value = "300";
    }
    setAddCameraStatus(null, "");
    syncPresetFields(false);
  }

  function closeAddCameraForm() {
    resetAddCameraForm();
    if (addCameraCard) {
      addCameraCard.classList.add("hidden");
    }
    if (btnShowAddCamera) {
      btnShowAddCamera.textContent = "+ Add Camera";
    }
  }

  function resolveFormCameraInput(requireName) {
    const preset = camPreset ? camPreset.value : "tapo_main";
    const name = camName ? camName.value.trim() : "";
    if (requireName && !name) {
      throw new Error("Please enter a camera name.");
    }

    let rtspUrl = "";
    if (preset === "custom") {
      rtspUrl = camRtspUrl ? camRtspUrl.value.trim() : "";
      if (!rtspUrl) {
        throw new Error("Please enter an RTSP URL (e.g. rtsp://192.168.1.50:554/stream1).");
      }
      if (!/^rtsps?:\/\//i.test(rtspUrl)) {
        throw new Error("RTSP URL must start with rtsp:// or rtsps://.");
      }
    } else {
      const host = camHost ? camHost.value.trim() : "";
      if (!host) {
        throw new Error("Please enter the camera IP address or hostname.");
      }
      if (host.includes("://") || host.includes("/") || host.includes("@") || /\s/.test(host)) {
        throw new Error("Enter only the camera IP or hostname (e.g. 192.168.1.50), or switch to Custom RTSP URL.");
      }
      rtspUrl = buildPresetRtspUrl(preset, host);
    }

    const segSec = Number.parseInt(camSegmentSeconds ? camSegmentSeconds.value : "300", 10);
    if (!Number.isFinite(segSec) || segSec < 2 || segSec > 86400) {
      throw new Error("Segment seconds must be between 2 and 86400.");
    }

    const audioMode = preset === "custom"
      ? (camAudioMode ? camAudioMode.value : "aac")
      : (camAudioMode ? camAudioMode.value : "aac");
    const username = camUsername && camUsername.value.trim() ? camUsername.value.trim() : null;
    const password = camPassword && camPassword.value ? camPassword.value : null;

    return {
      name,
      rtsp_url: rtspUrl,
      username,
      password,
      audio_mode: audioMode,
      segment_seconds: segSec,
      rtsp_transport: "tcp",
      enabled: true,
    };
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

  function cameraName(cameraId) {
    const found = camerasCache.find((c) => c.id === cameraId);
    return found ? found.name : cameraId;
  }

  function cameraColorClass(cameraId) {
    const idStr = String(cameraId || "");
    const idx = camerasCache.findIndex((c) => c.id === idStr);
    if (idx >= 0) {
      return `cam-color-${idx % 8}`;
    }
    let hash = 0;
    for (let i = 0; i < idStr.length; i += 1) {
      hash = (hash * 31 + idStr.charCodeAt(i)) >>> 0;
    }
    return `cam-color-${hash % 8}`;
  }

  function syncCameraFilterPills() {
    if (!cameraFilterPills) return;
    const activeCam = filterCamera.value || "";
    cameraFilterPills.classList.toggle("has-active-camera", Boolean(activeCam));
    for (const btn of cameraFilterPills.querySelectorAll(".cam-filter-pill")) {
      const btnCam = btn.dataset.cameraId || "";
      const isActive = btnCam === activeCam;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-pressed", isActive ? "true" : "false");
    }
  }

  function renderCameraFilterPills(totalActiveCount) {
    if (!cameraFilterPills) return;
    cameraFilterPills.innerHTML = "";
    const fallbackTotal = camerasCache.reduce((sum, c) => sum + (Number(c.segment_count) || 0), 0);
    const totalCount = Number.isFinite(Number(totalActiveCount)) ? Number(totalActiveCount) : fallbackTotal;

    const allBtn = document.createElement("button");
    allBtn.type = "button";
    allBtn.className = "cam-pill cam-filter-pill";
    allBtn.dataset.cameraId = "";
    allBtn.title = "Show clips from all cameras";
    const allLabel = document.createElement("span");
    allLabel.textContent = "All Cameras";
    const allCount = document.createElement("span");
    allCount.className = "cam-pill-count";
    allCount.textContent = String(totalCount);
    allBtn.appendChild(allLabel);
    allBtn.appendChild(allCount);
    allBtn.addEventListener("click", () => setCameraFilter("", { toggle: false }));
    cameraFilterPills.appendChild(allBtn);

    for (const cam of camerasCache) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `cam-pill cam-filter-pill ${cameraColorClass(cam.id)}`;
      btn.dataset.cameraId = cam.id;
      btn.title = `Filter clips by ${cam.name}`;
      const nameSpan = document.createElement("span");
      nameSpan.textContent = cam.name;
      const countSpan = document.createElement("span");
      countSpan.className = "cam-pill-count";
      countSpan.textContent = String(cam.segment_count ?? 0);
      btn.appendChild(nameSpan);
      btn.appendChild(countSpan);
      btn.addEventListener("click", () => setCameraFilter(cam.id));
      cameraFilterPills.appendChild(btn);
    }

    syncCameraFilterPills();
  }

  function setCameraFilter(camId, options = {}) {
    const target = String(camId || "");
    const shouldToggle = options.toggle !== false;
    const nextValue = shouldToggle && target !== "" && filterCamera.value === target ? "" : target;
    if (nextValue !== "" && !Array.from(filterCamera.options).some((opt) => opt.value === nextValue)) {
      const opt = document.createElement("option");
      opt.value = nextValue;
      opt.textContent = cameraName(nextValue);
      filterCamera.appendChild(opt);
    }
    filterCamera.value = nextValue;
    syncCameraFilterPills();
    resetPageAndLoad();
    if (options.scrollToSegments && segmentsSection && typeof segmentsSection.scrollIntoView === "function") {
      segmentsSection.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  async function loadStatus() {
    const data = await apiFetch("/api/status");
    camerasCache = data.cameras || [];
    storageSummary.textContent =
      `Recorded: ${fmtBytes(data.storage.total_bytes)} (${data.storage.active_count} segments, ` +
      `${data.storage.motion_count || 0} motion, ${data.storage.pinned_count} pinned) · Disk free: ${fmtBytes(data.disk.free_bytes)}`;

    diskAlert.classList.toggle("hidden", !data.disk_paused);

    camerasGrid.innerHTML = "";
    const prevSelected = filterCamera.value;
    filterCamera.innerHTML = '<option value="">All cameras</option>';

    for (const cam of camerasCache) {
      const opt = document.createElement("option");
      opt.value = cam.id;
      opt.textContent = cam.name;
      filterCamera.appendChild(opt);

      const card = document.createElement("div");
      card.className = "cam-card";

      const hdr = document.createElement("div");
      hdr.className = "cam-card-header";
      const camPill = document.createElement("button");
      camPill.type = "button";
      camPill.className = `cam-pill ${cameraColorClass(cam.id)}`;
      camPill.textContent = cam.name;
      camPill.title = `Filter clips by ${cam.name}`;
      camPill.addEventListener("click", () => {
        setCameraFilter(cam.id, { toggle: false, scrollToSegments: true });
      });
      const badge = document.createElement("span");
      badge.className = `badge ${statusBadgeClass(cam.status)}`;
      badge.textContent = cam.status;
      hdr.appendChild(camPill);
      hdr.appendChild(badge);
      card.appendChild(hdr);

      const details = document.createElement("div");
      details.className = "muted";
      details.textContent = `${cam.segment_count} clips (${cam.motion_count || 0} motion) · ${fmtBytes(cam.total_bytes)}`;
      card.appendChild(details);

      if (cam.last_frame_at) {
        const last = document.createElement("div");
        last.className = "muted";
        last.textContent = `Last frame: ${fmtLocalTime(cam.last_frame_at)}`;
        last.title = cam.last_frame_at;
        card.appendChild(last);
      }
      if (cam.last_error) {
        const err = document.createElement("div");
        err.className = "error-banner";
        err.textContent = cam.last_error;
        card.appendChild(err);
      }

      const footer = document.createElement("div");
      footer.className = "cam-card-footer";
      const idSpan = document.createElement("span");
      idSpan.className = "cam-id-label muted";
      idSpan.textContent = cam.id;
      idSpan.title = cam.rtsp_url ? `${cam.id} · ${cam.rtsp_url}` : cam.id;

      const removeBtn = document.createElement("button");
      removeBtn.type = "button";
      removeBtn.className = "btn-danger cam-remove-btn";
      removeBtn.textContent = "Remove";
      removeBtn.title = `Stop recording and remove ${cam.name}`;
      removeBtn.addEventListener("click", async () => {
        const confirmed = window.confirm(
          `Remove camera "${cam.name}" (${cam.id}) and stop recording?\n\nExisting recorded clips remain intact on disk.`
        );
        if (!confirmed) return;
        removeBtn.disabled = true;
        try {
          await apiFetch(`/api/cameras/${encodeURIComponent(cam.id)}`, {
            method: "DELETE",
          });
          if (filterCamera.value === cam.id) {
            filterCamera.value = "";
          }
          await refreshAll();
        } catch (err) {
          removeBtn.disabled = false;
          alert(`Failed to remove camera: ${err.message}`);
        }
      });

      footer.appendChild(idSpan);
      footer.appendChild(removeBtn);
      card.appendChild(footer);
      camerasGrid.appendChild(card);
    }

    if (prevSelected && !Array.from(filterCamera.options).some((opt) => opt.value === prevSelected)) {
      const extraOpt = document.createElement("option");
      extraOpt.value = prevSelected;
      extraOpt.textContent = cameraName(prevSelected);
      filterCamera.appendChild(extraOpt);
    }
    filterCamera.value = prevSelected;
    renderCameraFilterPills(data.storage ? data.storage.active_count : undefined);
    renderLiveGrid();
  }

  async function loadSegments() {
    const params = new URLSearchParams({
      limit: String(PAGE_SIZE),
      offset: String(currentOffset),
    });
    if (filterCamera.value) params.set("camera_id", filterCamera.value);
    if (filterMotion.checked) params.set("motion", "true");
    if (filterPinned.checked) params.set("pinned", "true");
    if (filterSince.value) {
      const sinceDate = new Date(filterSince.value);
      if (!Number.isNaN(sinceDate.getTime())) {
        params.set("since", sinceDate.toISOString());
      }
    }
    if (filterUntil.value) {
      const untilDate = new Date(filterUntil.value);
      if (!Number.isNaN(untilDate.getTime())) {
        params.set("until", untilDate.toISOString());
      }
    }

    let data = await apiFetch(`/api/segments?${params.toString()}`);
    if (data.count === 0 && (data.total || 0) > 0 && currentOffset > 0) {
      currentOffset = Math.max(0, Math.floor((data.total - 1) / PAGE_SIZE) * PAGE_SIZE);
      params.set("offset", String(currentOffset));
      data = await apiFetch(`/api/segments?${params.toString()}`);
    }

    loadedSegments = Array.isArray(data.segments) ? data.segments : [];
    const count = data.count ?? loadedSegments.length;
    const total = data.total ?? count;
    const offset = data.offset ?? currentOffset;
    if (total === 0 || count === 0) {
      segmentsPageInfo.textContent = "Showing 0 of 0";
    } else {
      segmentsPageInfo.textContent = `Showing ${offset + 1}–${offset + count} of ${total}`;
    }
    btnPrevPage.disabled = offset <= 0;
    btnNextPage.disabled = offset + count >= total;

    segmentsTbody.innerHTML = "";

    for (const seg of loadedSegments) {
      const tr = document.createElement("tr");
      tr.dataset.segmentId = seg.segment_id;
      if (currentSegment && seg.segment_id === currentSegment.segment_id) {
        tr.classList.add("playing-row");
      }

      const tdTime = document.createElement("td");
      tdTime.textContent = fmtLocalTime(seg.started_at);
      tdTime.title = seg.started_at;
      tr.appendChild(tdTime);

      const tdCam = document.createElement("td");
      const camLabel = cameraName(seg.camera_id);
      const camBtn = document.createElement("button");
      camBtn.type = "button";
      camBtn.className = `cam-pill ${cameraColorClass(seg.camera_id)}`;
      camBtn.textContent = camLabel;
      camBtn.title = `Filter clips by ${camLabel}`;
      camBtn.addEventListener("click", () => setCameraFilter(seg.camera_id));
      tdCam.appendChild(camBtn);
      tr.appendChild(tdCam);

      const tdDur = document.createElement("td");
      tdDur.textContent = fmtDuration(seg.duration_sec);
      tr.appendChild(tdDur);

      const tdSize = document.createElement("td");
      tdSize.textContent = fmtBytes(seg.ciphertext_size);
      tr.appendChild(tdSize);

      const tdMotion = document.createElement("td");
      if (seg.has_motion) {
        const mBadge = document.createElement("span");
        mBadge.className = "badge badge-motion";
        mBadge.textContent = seg.motion_events > 1 ? `Motion (${seg.motion_events})` : "Motion";
        const pct = ((seg.motion_score || 0) * 100).toFixed(1);
        mBadge.title = `${seg.motion_events} motion keyframe(s), peak area ${pct}%`;
        tdMotion.appendChild(mBadge);
      } else {
        tdMotion.textContent = "—";
      }
      tr.appendChild(tdMotion);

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

  function applyPlaybackRate() {
    videoPlayer.defaultPlaybackRate = currentPlaybackRate;
    videoPlayer.playbackRate = currentPlaybackRate;
  }

  function setPlaybackSpeed(rate) {
    const parsed = Number(rate);
    if (!Number.isFinite(parsed) || parsed <= 0) return;
    currentPlaybackRate = parsed;
    applyPlaybackRate();
    for (const btn of speedButtons) {
      btn.classList.toggle("active", Number(btn.dataset.speed) === currentPlaybackRate);
    }
  }

  function updatePlayingRowHighlight() {
    const activeId = currentSegment ? currentSegment.segment_id : null;
    for (const row of segmentsTbody.querySelectorAll("tr")) {
      row.classList.toggle("playing-row", Boolean(activeId && row.dataset.segmentId === activeId));
    }
  }

  function findNextChronologicalSegment(seg) {
    if (!seg || !Array.isArray(loadedSegments) || loadedSegments.length === 0) {
      return null;
    }
    const idx = loadedSegments.findIndex((s) => s.segment_id === seg.segment_id);
    if (idx > 0) {
      for (let i = idx - 1; i >= 0; i -= 1) {
        const candidate = loadedSegments[i];
        if (candidate.camera_id === seg.camera_id) {
          return candidate;
        }
      }
      return null;
    }
    if (idx === 0) {
      return null;
    }
    const baseMs = Date.parse(seg.started_at);
    let best = null;
    let bestMs = Infinity;
    for (const candidate of loadedSegments) {
      if (candidate.camera_id !== seg.camera_id || candidate.segment_id === seg.segment_id) {
        continue;
      }
      const candMs = Date.parse(candidate.started_at);
      if (!Number.isNaN(baseMs) && !Number.isNaN(candMs)) {
        if (candMs > baseMs && candMs < bestMs) {
          best = candidate;
          bestMs = candMs;
        }
      } else if (candidate.started_at > seg.started_at) {
        if (!best || candidate.started_at < best.started_at) {
          best = candidate;
        }
      }
    }
    return best;
  }

  function selectSegment(seg) {
    currentSegment = seg;
    const camLabel = cameraName(seg.camera_id);
    const motionTag = seg.has_motion
      ? ` · Motion (${seg.motion_events} events, peak ${((seg.motion_score || 0) * 100).toFixed(1)}%)`
      : "";
    playerSection.classList.remove("hidden");
    playerTitle.innerHTML = "";
    const playerCamPill = document.createElement("span");
    playerCamPill.className = `cam-pill ${cameraColorClass(seg.camera_id)}`;
    playerCamPill.textContent = camLabel;
    const playerTimeSpan = document.createElement("span");
    playerTimeSpan.textContent = `— ${fmtLocalTime(seg.started_at)}`;
    playerTitle.appendChild(playerCamPill);
    playerTitle.appendChild(document.createTextNode(" "));
    playerTitle.appendChild(playerTimeSpan);
    playerTitle.title = seg.started_at;
    playerMeta.textContent =
      `${fmtDuration(seg.duration_sec)} · ${fmtBytes(seg.plaintext_size || seg.ciphertext_size)}${motionTag} · ${seg.segment_id}`;
    pinNoteInput.value = seg.pin_note || "";
    btnTogglePin.textContent = seg.pinned ? "Unpin" : "Pin";
    btnDeleteClip.disabled = seg.pinned;
    btnDownloadClip.href = `/api/segments/${encodeURIComponent(seg.segment_id)}/download`;
    videoPlayer.src = `/api/segments/${encodeURIComponent(seg.segment_id)}/stream`;
    videoPlayer.load();
    applyPlaybackRate();
    updatePlayingRowHighlight();

    motionJumps.innerHTML = "";
    if (Array.isArray(seg.motion_timestamps) && seg.motion_timestamps.length > 0) {
      const label = document.createElement("span");
      label.className = "motion-jumps-label";
      label.textContent = "Jump to motion:";
      motionJumps.appendChild(label);

      let added = 0;
      for (const rawTs of seg.motion_timestamps) {
        const ts = Number(rawTs);
        if (!Number.isFinite(ts) || ts < 0) continue;
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "motion-chip";
        chip.textContent = fmtMotionOffset(ts);
        chip.title = `Jump to ${ts.toFixed(1)}s`;
        chip.addEventListener("click", () => {
          videoPlayer.currentTime = ts;
          applyPlaybackRate();
          videoPlayer.play().catch(() => {});
        });
        motionJumps.appendChild(chip);
        added += 1;
      }

      if (added > 0) {
        motionJumps.classList.remove("hidden");
      } else {
        motionJumps.innerHTML = "";
        motionJumps.classList.add("hidden");
      }
    } else {
      motionJumps.classList.add("hidden");
    }
  }

  async function refreshAll() {
    await loadStatus();
    await loadSegments();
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
      updatePlayingRowHighlight();
      playerSection.classList.add("hidden");
      motionJumps.innerHTML = "";
      motionJumps.classList.add("hidden");
      videoPlayer.removeAttribute("src");
      videoPlayer.load();
      await refreshAll();
    } catch (err) {
      alert(err.message);
    }
  });

  for (const btn of speedButtons) {
    btn.addEventListener("click", () => {
      setPlaybackSpeed(Number(btn.dataset.speed));
    });
  }

  videoPlayer.addEventListener("loadedmetadata", () => {
    applyPlaybackRate();
  });

  videoPlayer.addEventListener("ended", () => {
    if (!playerAutonext || !playerAutonext.checked || !currentSegment) return;
    const nextSeg = findNextChronologicalSegment(currentSegment);
    if (!nextSeg) return;
    selectSegment(nextSeg);
    applyPlaybackRate();
    videoPlayer.play().catch(() => {});
  });

  btnToggleLive.addEventListener("click", () => {
    liveEnabled = !liveEnabled;
    syncLiveStreams();
  });

  if (btnShowAddCamera && addCameraCard) {
    btnShowAddCamera.addEventListener("click", () => {
      const willOpen = addCameraCard.classList.contains("hidden");
      if (willOpen) {
        resetAddCameraForm();
        addCameraCard.classList.remove("hidden");
        btnShowAddCamera.textContent = "Close";
        if (camName) camName.focus();
      } else {
        closeAddCameraForm();
      }
    });
  }

  if (btnCancelAddCamera) {
    btnCancelAddCamera.addEventListener("click", () => {
      closeAddCameraForm();
    });
  }

  if (camPreset) {
    camPreset.addEventListener("change", () => {
      setAddCameraStatus(null, "");
      syncPresetFields(true);
    });
  }

  if (camHost) {
    camHost.addEventListener("input", () => {
      syncPresetFields(false);
    });
  }

  if (btnTestCamera) {
    btnTestCamera.addEventListener("click", async () => {
      let payload;
      try {
        payload = resolveFormCameraInput(false);
      } catch (err) {
        setAddCameraStatus("err", err.message);
        return;
      }
      btnTestCamera.disabled = true;
      if (btnSaveCamera) btnSaveCamera.disabled = true;
      setAddCameraStatus("info", `Probing ${payload.rtsp_url}...`);
      try {
        const res = await apiFetch("/api/cameras/test", {
          method: "POST",
          body: JSON.stringify({
            rtsp_url: payload.rtsp_url,
            username: payload.username,
            password: payload.password,
            rtsp_transport: payload.rtsp_transport,
          }),
        });
        const v = res.video || {};
        const vDesc = v.codec
          ? `${String(v.codec).toUpperCase()}${v.width && v.height ? ` ${v.width}×${v.height}` : ""}${v.fps ? ` @ ${Math.round(v.fps)} fps` : ""}`
          : "video detected";
        const a = res.audio;
        const aDesc = a && a.codec
          ? `Audio: ${a.codec}${a.sample_rate ? ` (${a.sample_rate} Hz)` : ""}`
          : "Audio: none";
        setAddCameraStatus("ok", `Stream OK — ${vDesc} · ${aDesc}`);
      } catch (err) {
        setAddCameraStatus("err", `Stream test failed: ${err.message}`);
      } finally {
        btnTestCamera.disabled = false;
        if (btnSaveCamera) btnSaveCamera.disabled = false;
      }
    });
  }

  if (addCameraForm) {
    addCameraForm.addEventListener("submit", async (evt) => {
      evt.preventDefault();
      let payload;
      try {
        payload = resolveFormCameraInput(true);
      } catch (err) {
        setAddCameraStatus("err", err.message);
        return;
      }
      if (btnTestCamera) btnTestCamera.disabled = true;
      if (btnSaveCamera) btnSaveCamera.disabled = true;
      setAddCameraStatus("info", "Saving encrypted credentials and starting recorder...");
      try {
        const created = await apiFetch("/api/cameras", {
          method: "POST",
          body: JSON.stringify(payload),
        });
        closeAddCameraForm();
        verifyBanner.className = "banner ok";
        verifyBanner.textContent =
          `Added camera "${created.name}" (${created.id}) — credentials stored in encrypted vault and recording started.`;
        verifyBanner.classList.remove("hidden");
        await refreshAll();
        setTimeout(() => {
          if (csrfToken) {
            loadStatus().catch(() => {});
          }
        }, 2500);
      } catch (err) {
        setAddCameraStatus("err", `Failed to add camera: ${err.message}`);
      } finally {
        if (btnTestCamera) btnTestCamera.disabled = false;
        if (btnSaveCamera) btnSaveCamera.disabled = false;
      }
    });
  }

  document.addEventListener("visibilitychange", () => {
    syncLiveStreams();
  });

  function resetPageAndLoad() {
    currentOffset = 0;
    loadSegments().catch(console.error);
  }

  filterCamera.addEventListener("change", () => {
    setCameraFilter(filterCamera.value, { toggle: false });
  });
  filterMotion.addEventListener("change", resetPageAndLoad);
  filterPinned.addEventListener("change", resetPageAndLoad);
  filterSince.addEventListener("change", resetPageAndLoad);
  filterUntil.addEventListener("change", resetPageAndLoad);

  btnClearDates.addEventListener("click", () => {
    filterSince.value = "";
    filterUntil.value = "";
    resetPageAndLoad();
  });

  btnPrevPage.addEventListener("click", () => {
    if (currentOffset <= 0) return;
    currentOffset = Math.max(0, currentOffset - PAGE_SIZE);
    loadSegments().catch(console.error);
  });

  btnNextPage.addEventListener("click", () => {
    currentOffset += PAGE_SIZE;
    loadSegments().catch(console.error);
  });

  // Bootstrap session check
  apiFetch("/api/auth/me")
    .then(async (me) => {
      csrfToken = me.csrf_token;
      showDashboard();
      await refreshAll();
    })
    .catch(() => showLogin());
})();
