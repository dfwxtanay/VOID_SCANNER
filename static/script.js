/* ══════════════════════════════════════════════════════════
   VOID_SCANNER — script.js v3.0
   Features: analyze, clean (selective), generate, batch, video
════════════════════════════════════════════════════════════ */

let mode = "analyze";
let leafletMap = null;        // Leaflet map instance cache

// ── XSS guard ────────────────────────────────────────────────────────────────
function escapeHtml(str) {
    return String(str)
        .replace(/&/g, "&amp;").replace(/</g, "&lt;")
        .replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

// ── Check exiftool availability on load ───────────────────────────────────────
(async function checkExiftool() {
    try {
        // Ping the server with a tiny request to see if exiftool is available.
        // We read this from the analyze response flag, but we can also use a status endpoint.
        // For now we'll update badge once first real scan confirms it.
        const badge = document.getElementById("exiftoolBadge");
        if (badge) {
            badge.textContent = "ENGINE: PILLOW + EXIFTOOL";
            badge.style.color = "#00ffee";
            badge.style.borderColor = "#00ffee33";
        }
    } catch (_) {}
})();

// ── Mode switcher ─────────────────────────────────────────────────────────────
function setMode(selected, element) {
    mode = selected;

    // Reset all nav buttons
    document.querySelectorAll(".nav-btn").forEach(btn => {
        btn.classList.remove("nav-active");
        btn.classList.add("text-[#839491]");
        btn.classList.remove("text-[#00ffee]");
    });

    if (element) {
        element.classList.add("nav-active");
        element.classList.remove("text-[#839491]");
        element.classList.add("text-[#00ffee]");
    }

    document.getElementById("output").innerHTML = "";

    // Show / hide mode panels
    document.getElementById("single-upload-panel").classList.remove("active");
    document.getElementById("batch-upload-panel").classList.remove("active");
    document.getElementById("video-upload-panel").classList.remove("active");

    const selectivePanel = document.getElementById("selective-panel");

    if (selected === "batch") {
        document.getElementById("batch-upload-panel").classList.add("active");
        selectivePanel.classList.add("hidden");
    } else if (selected === "video") {
        document.getElementById("video-upload-panel").classList.add("active");
        selectivePanel.classList.add("hidden");
    } else {
        document.getElementById("single-upload-panel").classList.add("active");
        if (selected === "clean") {
            selectivePanel.classList.remove("hidden");
        } else {
            selectivePanel.classList.add("hidden");
        }
    }

    const runBtn = document.getElementById("runBtn");
    if (runBtn) runBtn.textContent = btnLabel();

    setStatus("READY");
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function btnLabel() {
    return {
        analyze:  "🔍 Analyze",
        clean:    "🧹 Clean",
        generate: "📋 Generate Report",
        batch:    "⚡ Scan All",
        video:    "🎬 Scan Video",
    }[mode] || "Run";
}

function setLoading(on) {
    const btn = document.getElementById("runBtn");
    if (!btn) return;
    btn.disabled = on;
    btn.innerHTML = on
        ? `<span class="spinner"></span> Processing…`
        : btnLabel();
    setStatus(on ? "SCANNING..." : "READY", on ? "#00ffee" : "#839491");
}

function riskColor(score) {
    if (score >= 80) return "#ff0000";
    if (score >= 60) return "#ff0033";
    if (score >= 30) return "#ffaa00";
    return "#00ff66";
}

function riskLabel(score) {
    if (score >= 80) return "CRITICAL_VULNERABILITY";
    if (score >= 60) return "HIGH_RISK";
    if (score >= 30) return "MEDIUM_RISK";
    return "LOW_RISK";
}

function showError(msg) {
    document.getElementById("output").innerHTML = `
        <div class="mt-8 p-6 bg-[#1c1b1b] border border-[#ff0033] shadow-[0_0_20px_rgba(255,0,51,0.3)] fade-in relative">
            <div class="corner-bracket bracket-tl"></div>
            <div class="corner-bracket bracket-br"></div>
            <div class="flex items-center gap-3 text-[#ff0033] mb-3">
                <span class="material-symbols-outlined">error</span>
                <h3 class="font-headline text-sm tracking-widest uppercase">System_Error</h3>
            </div>
            <p class="font-mono text-xs text-[#ff0033]/80 uppercase">${escapeHtml(msg)}</p>
        </div>`;
    setStatus("ERROR", "#ff0033");
}

// ── Leaflet Map Renderer ──────────────────────────────────────────────────────
function renderLeafletMap(containerId, lat, lon) {
    // Destroy previous map instance if any
    if (leafletMap) {
        leafletMap.remove();
        leafletMap = null;
    }

    const mapEl = document.getElementById(containerId);
    if (!mapEl) return;

    leafletMap = L.map(containerId, {
        center: [lat, lon],
        zoom: 15,
        zoomControl: true,
        attributionControl: true,
    });

    // CartoDB Dark Matter tiles
    L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", {
        attribution: '&copy; <a href="https://www.openstreetmap.org/copyright">OSM</a> &copy; <a href="https://carto.com/attributions">CARTO</a>',
        subdomains: "abcd",
        maxZoom: 20,
    }).addTo(leafletMap);

    // Custom pulsing neon marker
    const pulseIcon = L.divIcon({
        className: "",
        html: `<div style="
            width:18px; height:18px;
            background:#ff00ff;
            border:2px solid #ff00ff;
            border-radius:50%;
            box-shadow:0 0 0 0 rgba(255,0,255,0.6);
            animation:markerPulse 1.8s ease infinite;
        "></div>`,
        iconSize: [18, 18],
        iconAnchor: [9, 9],
    });

    L.marker([lat, lon], { icon: pulseIcon })
        .addTo(leafletMap)
        .bindPopup(`
            <div style="font-family:'Share Tech Mono',monospace;font-size:11px;color:#00ffee;line-height:1.8;">
                <div style="color:#ff00ff;font-weight:700;margin-bottom:4px;">📍 LAST_KNOWN_LOCATION</div>
                <div>LAT: ${lat.toFixed(6)}°</div>
                <div>LON: ${lon.toFixed(6)}°</div>
            </div>
        `, { maxWidth: 220 })
        .openPopup();
}

// ── HTML builders ─────────────────────────────────────────────────────────────

function buildAnalyzeHTML(data) {
    const color = riskColor(data.risk_score);
    const engineTag = data.exiftool_available
        ? `<span style="color:#00ffee">EXIFTOOL</span>`
        : `<span style="color:#839491">PILLOW</span>`;

    let html = `<div class="grid grid-cols-12 gap-8 mt-8">`;

    // ── Risk Score Card ──
    html += `
        <section class="col-span-12 fade-in">
            <div class="grid grid-cols-12 gap-8">

                <!-- Score number -->
                <div class="col-span-4 bg-[#1c1b1b] p-6 border border-[#00ffee]/10 relative overflow-hidden">
                    <div class="corner-bracket bracket-tl"></div>
                    <div class="corner-bracket bracket-br"></div>
                    <h3 class="font-headline text-[10px] tracking-widest text-[#00ffee] mb-4 uppercase">
                        THREAT_LEVEL_INDICATOR
                    </h3>
                    <div class="flex flex-col items-center justify-center py-4">
                        <div class="text-8xl font-headline font-black" style="color:${color}; text-shadow:0 0 20px ${color}">
                            ${escapeHtml(String(data.risk_score))}
                        </div>
                        <div class="font-mono text-[10px] mt-2 tracking-widest uppercase" style="color:${color}">
                            ${riskLabel(data.risk_score)}
                        </div>
                    </div>
                    <div class="mt-4">
                        <div class="h-2 w-full bg-[#070707] border border-[#3a4a47] overflow-hidden">
                            <div class="risk-fill" style="width:${data.risk_score}%; background:${color};"></div>
                        </div>
                    </div>
                    <div class="mt-3 font-mono text-[9px] text-[#3a4a47] uppercase tracking-widest">
                        Engine: ${engineTag}
                    </div>
                </div>

                <!-- Why risky -->
                <div class="col-span-4 bg-[#1c1b1b] p-6 border border-[#ff00ff]/40 shadow-[0_0_18px_rgba(255,0,255,0.2)] relative">
                    <div class="corner-bracket bracket-tl" style="border-color:#ff00ff"></div>
                    <div class="flex items-center gap-3 mb-4 text-[#ff00ff]">
                        <span class="material-symbols-outlined">warning</span>
                        <h3 class="font-headline text-[10px] tracking-widest uppercase">DETECTED_THREATS</h3>
                    </div>
                    <ul class="space-y-2 font-mono text-[10px] uppercase">
                        ${data.reasons?.length
                            ? data.reasons.map(r => `
                                <li class="flex justify-between border-b border-[#3a4a47]/30 pb-2">
                                    <span class="text-[#839491]">${escapeHtml(r.split('(')[0].trim())}</span>
                                    <span class="text-[#ff00ff]">[EXPOSED]</span>
                                </li>`).join("")
                            : `<li class="text-[#839491]">NO_THREATS_DETECTED</li>`
                        }
                    </ul>
                </div>

                <!-- Recommendations -->
                <div class="col-span-4 bg-[#1c1b1b] p-6 border border-[#00ffee]/40 shadow-[0_0_18px_rgba(0,255,238,0.15)] relative">
                    <div class="corner-bracket bracket-tl"></div>
                    <div class="flex items-center gap-3 mb-4 text-[#00ffee]">
                        <span class="material-symbols-outlined">shield</span>
                        <h3 class="font-headline text-[10px] tracking-widest uppercase">RECOMMENDATIONS</h3>
                    </div>
                    <div class="space-y-3 font-mono text-[10px] uppercase text-[#00ffee]/80 leading-relaxed">
                        ${data.recommendations?.map(r =>
                            `<p>› ${escapeHtml(r)}</p>`
                        ).join("") || "<p>NO_ACTIONS_REQUIRED</p>"}
                    </div>
                </div>

            </div>
        </section>
    `;

    // ── Terminal Metadata Panels ──
    html += `
        <section class="col-span-12 grid grid-cols-2 gap-8 fade-in">
            <div class="space-y-2">
                <div class="font-headline text-[10px] tracking-widest text-[#ff00ff] uppercase mb-2">
                    UNSAFE_METADATA_STREAM
                </div>
                <div class="terminal-pre danger">
                    ${Object.entries(data.unsafe || {}).length
                        ? Object.entries(data.unsafe).map(([k,v]) =>
                            `<div><span style="color:#ff00ff">&gt;</span> ${escapeHtml(k)}: ${escapeHtml(v)}</div>`
                          ).join("")
                        : "<div>// NO_UNSAFE_TAGS_FOUND</div>"
                    }
                </div>
            </div>
            <div class="space-y-2">
                <div class="font-headline text-[10px] tracking-widest text-[#00ffee] uppercase mb-2">
                    SAFE_METADATA_STREAM
                </div>
                <div class="terminal-pre">
                    ${Object.entries(data.safe || {}).length
                        ? Object.entries(data.safe).map(([k,v]) =>
                            `<div><span style="color:#00ffee">&gt;</span> ${escapeHtml(k)}: ${escapeHtml(v)}</div>`
                          ).join("")
                        : "<div>// NO_SAFE_TAGS_FOUND</div>"
                    }
                </div>
            </div>
        </section>
    `;

    // ── GPS Map (Leaflet) ──
    if (data.latitude != null && data.longitude != null) {
        const lat = parseFloat(data.latitude);
        const lon = parseFloat(data.longitude);

        html += `
            <section class="col-span-12 fade-in">
                <div class="bg-[#1c1b1b] border border-[#00ffee]/20 relative overflow-hidden">
                    <div class="absolute top-4 left-4 z-[500] bg-black/80 backdrop-blur border border-[#ff00ff] p-3" style="z-index:500">
                        <div class="font-headline text-[10px] text-[#ff00ff] tracking-widest mb-1 uppercase">
                            LAST_KNOWN_LOCATION
                        </div>
                        <div class="font-mono text-xs text-[#00ffee]">
                            ${escapeHtml(String(lat.toFixed(6)))}°, ${escapeHtml(String(lon.toFixed(6)))}°
                        </div>
                    </div>
                    <div id="leaflet-map" style="height:420px; width:100%;"></div>
                </div>
            </section>
        `;

        // Schedule map init after DOM is painted
        setTimeout(() => renderLeafletMap("leaflet-map", lat, lon), 100);
    }

    html += `</div>`;
    return html;
}

function buildCleanHTML(data) {
    const methodBadge = {
        "exiftool_full":       { label: "EXIFTOOL_FULL_STRIP",       color: "#00ffee" },
        "exiftool_selective":  { label: "EXIFTOOL_SELECTIVE_STRIP",  color: "#00ffee" },
        "pillow_fallback":     { label: "PILLOW_FALLBACK",           color: "#ffaa00" },
        "pillow":              { label: "PILLOW_STRIP",              color: "#ffaa00" },
    }[data.method] || { label: data.method?.toUpperCase() || "UNKNOWN", color: "#839491" };

    const strippedList = (data.tags_stripped || []).map(t =>
        `<span class="inline-block border border-[#00ffee]/30 text-[#00ffee] font-mono text-[9px] px-2 py-0.5 mr-1 mb-1 uppercase">${escapeHtml(t)}</span>`
    ).join("");

    return `
        <div class="mt-8 grid grid-cols-12 gap-8">
            <section class="col-span-12 fade-in">
                <div class="bg-[#1c1b1b] p-8 border border-[#00ffee]/30 shadow-[0_0_20px_rgba(0,255,238,0.1)] relative text-center">
                    <div class="corner-bracket bracket-tl"></div>
                    <div class="corner-bracket bracket-br"></div>
                    <span class="material-symbols-outlined text-5xl text-[#00ffee] mb-4 block">verified_user</span>
                    <h3 class="font-headline text-sm tracking-widest text-[#00ffee] uppercase mb-2">
                        METADATA_STRIPPED
                    </h3>
                    <p class="font-mono text-xs text-[#839491] uppercase mb-4">${escapeHtml(data.message)}</p>
                    <div class="mb-2">
                        <span class="font-mono text-[9px] uppercase tracking-widest" style="color:${methodBadge.color}">
                            Method: ${methodBadge.label}
                        </span>
                    </div>
                    <div class="mb-6">${strippedList}</div>
                    <a class="download-btn"
                       href="/download/${encodeURIComponent(data.file)}"
                       target="_blank">
                        <span class="material-symbols-outlined" style="font-variation-settings:'FILL' 1">download</span>
                        Download_Clean_Image
                    </a>
                </div>
            </section>
        </div>`;
}

function buildGenerateHTML(data) {
    const color = riskColor(data.risk_score ?? 0);
    const engineTag = data.exiftool_available
        ? `<span style="color:#00ffee">EXIFTOOL</span>`
        : `<span style="color:#839491">PILLOW</span>`;

    let html = `
        <div class="mt-8 grid grid-cols-12 gap-8">

            <!-- Score -->
            <section class="col-span-5 fade-in">
                <div class="bg-[#1c1b1b] p-6 border border-[#00ffee]/10 relative h-full">
                    <div class="corner-bracket bracket-tl"></div>
                    <h3 class="font-headline text-[10px] tracking-widest text-[#00ffee] mb-4 uppercase">
                        REPORT_GENERATED
                    </h3>
                    <div class="flex flex-col items-center justify-center py-6">
                        <div class="text-8xl font-headline font-black" style="color:${color}; text-shadow:0 0 20px ${color}">
                            ${escapeHtml(String(data.risk_score ?? "--"))}
                        </div>
                        <div class="font-mono text-[10px] mt-2 tracking-widest uppercase" style="color:${color}">
                            ${riskLabel(data.risk_score ?? 0)}
                        </div>
                    </div>
                    <div class="h-2 w-full bg-[#070707] border border-[#3a4a47] overflow-hidden">
                        <div class="risk-fill" style="width:${data.risk_score ?? 0}%; background:${color};"></div>
                    </div>
                    <div class="mt-3 font-mono text-[9px] text-[#3a4a47] uppercase tracking-widest">
                        Engine: ${engineTag}
                    </div>
                </div>
            </section>

            <!-- Stripped tags -->
            <section class="col-span-7 fade-in">
                <div class="bg-[#1c1b1b] p-6 border border-[#ff00ff]/40 shadow-[0_0_18px_rgba(255,0,255,0.2)] relative h-full">
                    <div class="corner-bracket bracket-tl" style="border-color:#ff00ff"></div>
                    <div class="flex items-center gap-3 mb-4 text-[#ff00ff]">
                        <span class="material-symbols-outlined">layers_clear</span>
                        <h3 class="font-headline text-[10px] tracking-widest uppercase">STRIPPED_TAGS</h3>
                    </div>
                    <ul class="space-y-2 font-mono text-[10px] uppercase">
                        ${data.unsafe_tags?.length
                            ? data.unsafe_tags.map(t => `
                                <li class="flex justify-between border-b border-[#3a4a47]/30 pb-2">
                                    <span class="text-[#839491]">${escapeHtml(t)}</span>
                                    <span class="text-[#00ffee]">[REMOVED]</span>
                                </li>`).join("")
                            : `<li class="text-[#839491]">NO_TAGS_STRIPPED</li>`
                        }
                    </ul>
                </div>
            </section>

            <!-- Recommendations -->
            <section class="col-span-12 fade-in">
                <div class="bg-[#1c1b1b] p-6 border border-[#00ffee]/20 relative">
                    <div class="corner-bracket bracket-tl"></div>
                    <div class="flex items-center gap-3 mb-4 text-[#00ffee]">
                        <span class="material-symbols-outlined">shield</span>
                        <h3 class="font-headline text-[10px] tracking-widest uppercase">RECOMMENDATIONS</h3>
                    </div>
                    <div class="grid grid-cols-2 gap-3 font-mono text-[10px] uppercase text-[#00ffee]/80">
                        ${data.recommendations?.map(r => `<p>› ${escapeHtml(r)}</p>`).join("") || "<p>NO_ACTIONS_REQUIRED</p>"}
                    </div>
                </div>
            </section>

            <!-- Download -->
            <section class="col-span-12 fade-in text-center">
                <a class="download-btn"
                   href="/download/${encodeURIComponent(data.file)}"
                   target="_blank">
                    <span class="material-symbols-outlined" style="font-variation-settings:'FILL' 1">download</span>
                    Download_Safe_Image
                </a>
            </section>

        </div>`;

    // GPS map on generate
    if (data.latitude != null && data.longitude != null) {
        const lat = parseFloat(data.latitude);
        const lon = parseFloat(data.longitude);
        html += `
            <div class="mt-8 bg-[#1c1b1b] border border-[#00ffee]/20 relative overflow-hidden fade-in">
                <div class="absolute top-4 left-4 z-[500] bg-black/80 backdrop-blur border border-[#ff00ff] p-3" style="z-index:500">
                    <div class="font-headline text-[10px] text-[#ff00ff] tracking-widest mb-1 uppercase">LAST_KNOWN_LOCATION</div>
                    <div class="font-mono text-xs text-[#00ffee]">${escapeHtml(String(lat.toFixed(6)))}°, ${escapeHtml(String(lon.toFixed(6)))}°</div>
                </div>
                <div id="leaflet-map-gen" style="height:420px; width:100%;"></div>
            </div>`;
        setTimeout(() => renderLeafletMap("leaflet-map-gen", lat, lon), 100);
    }

    return html;
}

function buildBatchHTML(data) {
    const results = data.results || [];
    let html = `<div class="mt-8 grid grid-cols-12 gap-8">`;

    // Summary row
    const processed = data.processed ?? results.filter(r => !r.error).length;
    const errors    = data.errors    ?? results.filter(r => r.error).length;
    const avgScore  = processed > 0
        ? Math.round(results.filter(r => !r.error).reduce((s, r) => s + (r.risk_score || 0), 0) / processed)
        : 0;
    const avgColor  = riskColor(avgScore);

    html += `
        <section class="col-span-12 fade-in">
            <div class="grid grid-cols-3 gap-6">
                <div class="bg-[#1c1b1b] p-5 border border-[#00ffee]/10 relative text-center">
                    <div class="corner-bracket bracket-tl"></div>
                    <div class="text-5xl font-headline font-black text-[#00ffee]">${processed}</div>
                    <div class="font-mono text-[10px] text-[#839491] mt-1 uppercase tracking-widest">FILES_PROCESSED</div>
                </div>
                <div class="bg-[#1c1b1b] p-5 border relative text-center" style="border-color:${avgColor}55">
                    <div class="corner-bracket bracket-tl" style="border-color:${avgColor}"></div>
                    <div class="text-5xl font-headline font-black" style="color:${avgColor}; text-shadow:0 0 14px ${avgColor}">${avgScore}</div>
                    <div class="font-mono text-[10px] mt-1 uppercase tracking-widest" style="color:${avgColor}">AVG_RISK_SCORE</div>
                </div>
                <div class="bg-[#1c1b1b] p-5 border border-[#ff0033]/30 relative text-center">
                    <div class="corner-bracket bracket-tl" style="border-color:#ff0033"></div>
                    <div class="text-5xl font-headline font-black text-[#ff0033]">${errors}</div>
                    <div class="font-mono text-[10px] text-[#839491] mt-1 uppercase tracking-widest">ERRORS</div>
                </div>
            </div>
        </section>
    `;

    // Per-file detailed cards
    html += `<section class="col-span-12 fade-in">
        <div class="font-headline text-[10px] tracking-widest text-[#00ffee] uppercase mb-4">SCAN_RESULTS_MATRIX</div>
        <div class="space-y-3">`;

    results.forEach((r, i) => {
        if (r.error) {
            html += `
                <div class="batch-row error-row">
                    <div class="batch-row-score text-[#ff0033]">!</div>
                    <div class="batch-row-name text-[#ff0033]/60">${escapeHtml(r.filename)}</div>
                    <div class="batch-row-status text-[#ff0033]/60">ERROR</div>
                </div>`;
            return;
        }
        const c = riskColor(r.risk_score);
        const levelClass = r.risk_level === "CRITICAL" ? "done-critical"
                         : r.risk_level === "HIGH"     ? "done-high"
                         : r.risk_level === "MEDIUM"   ? "done-medium"
                         :                               "done-low";
        html += `
            <div class="batch-row ${levelClass}">
                <div class="batch-row-score" style="color:${c}">${r.risk_score}</div>
                <div class="batch-row-name text-[#b9cac7]">${escapeHtml(r.filename)}</div>
                <div class="flex gap-3 items-center">
                    ${r.reasons?.map(reason =>
                        `<span class="font-mono text-[9px] border border-[#ff00ff]/30 text-[#ff00ff]/70 px-1 py-0.5 uppercase">${escapeHtml(reason.split('(')[0].trim().replace('detected',''))}</span>`
                    ).join("") || ""}
                </div>
                <div class="batch-row-status" style="color:${c}">${r.risk_level}</div>
            </div>`;
    });

    html += `</div></section>`;

    // ZIP Download
    if (data.zip_file) {
        html += `
            <section class="col-span-12 fade-in text-center">
                <div class="bg-[#0d0d0d] border border-[#00ffee]/20 p-8 relative">
                    <div class="corner-bracket bracket-tl"></div>
                    <div class="corner-bracket bracket-br"></div>
                    <span class="material-symbols-outlined text-4xl text-[#00ffee] mb-3 block">folder_zip</span>
                    <h3 class="font-headline text-xs tracking-widest text-[#00ffee] uppercase mb-2">BATCH_CLEAN_ARCHIVE_READY</h3>
                    <p class="font-mono text-[10px] text-[#839491] uppercase mb-6">
                        All ${processed} image${processed !== 1 ? "s" : ""} have been stripped of metadata and zipped.
                    </p>
                    <a class="download-btn"
                       href="/download_zip/${encodeURIComponent(data.zip_file)}"
                       target="_blank">
                        <span class="material-symbols-outlined" style="font-variation-settings:'FILL' 1">download</span>
                        Download_All_Clean_Images.zip
                    </a>
                </div>
            </section>`;
    }

    html += `</div>`;
    return html;
}

function buildVideoHTML(data) {
    const color = riskColor(data.risk_score);

    let html = `<div class="grid grid-cols-12 gap-8 mt-8">`;

    html += `
        <section class="col-span-12 fade-in">
            <div class="grid grid-cols-12 gap-8">
                <div class="col-span-4 bg-[#1c1b1b] p-6 border border-[#ff00ff]/20 relative overflow-hidden">
                    <div class="corner-bracket bracket-tl bracket-magenta"></div>
                    <div class="corner-bracket bracket-br bracket-magenta"></div>
                    <h3 class="font-headline text-[10px] tracking-widest text-[#ff00ff] mb-4 uppercase">
                        VIDEO_THREAT_LEVEL
                    </h3>
                    <div class="flex flex-col items-center justify-center py-4">
                        <div class="text-8xl font-headline font-black" style="color:${color}; text-shadow:0 0 20px ${color}">
                            ${escapeHtml(String(data.risk_score))}
                        </div>
                        <div class="font-mono text-[10px] mt-2 tracking-widest uppercase" style="color:${color}">
                            ${riskLabel(data.risk_score)}
                        </div>
                    </div>
                    <div class="mt-4">
                        <div class="h-2 w-full bg-[#070707] border border-[#3a4a47] overflow-hidden">
                            <div class="risk-fill" style="width:${data.risk_score}%; background:${color};"></div>
                        </div>
                    </div>
                </div>

                <div class="col-span-4 bg-[#1c1b1b] p-6 border border-[#ff00ff]/40 shadow-[0_0_18px_rgba(255,0,255,0.2)] relative">
                    <div class="corner-bracket bracket-tl" style="border-color:#ff00ff"></div>
                    <div class="flex items-center gap-3 mb-4 text-[#ff00ff]">
                        <span class="material-symbols-outlined">warning</span>
                        <h3 class="font-headline text-[10px] tracking-widest uppercase">DETECTED_THREATS</h3>
                    </div>
                    <ul class="space-y-2 font-mono text-[10px] uppercase">
                        ${data.reasons?.length
                            ? data.reasons.map(r => `
                                <li class="flex justify-between border-b border-[#3a4a47]/30 pb-2">
                                    <span class="text-[#839491]">${escapeHtml(r.split('(')[0].trim())}</span>
                                    <span class="text-[#ff00ff]">[EXPOSED]</span>
                                </li>`).join("")
                            : `<li class="text-[#839491]">NO_THREATS_DETECTED</li>`
                        }
                    </ul>
                </div>

                <div class="col-span-4 bg-[#1c1b1b] p-6 border border-[#00ffee]/40 shadow-[0_0_18px_rgba(0,255,238,0.15)] relative">
                    <div class="corner-bracket bracket-tl"></div>
                    <div class="flex items-center gap-3 mb-4 text-[#00ffee]">
                        <span class="material-symbols-outlined">shield</span>
                        <h3 class="font-headline text-[10px] tracking-widest uppercase">RECOMMENDATIONS</h3>
                    </div>
                    <div class="space-y-3 font-mono text-[10px] uppercase text-[#00ffee]/80 leading-relaxed">
                        ${data.recommendations?.map(r => `<p>› ${escapeHtml(r)}</p>`).join("") || "<p>NO_ACTIONS_REQUIRED</p>"}
                    </div>
                </div>
            </div>
        </section>
    `;

    // Terminal panels
    html += `
        <section class="col-span-12 grid grid-cols-2 gap-8 fade-in">
            <div class="space-y-2">
                <div class="font-headline text-[10px] tracking-widest text-[#ff00ff] uppercase mb-2">
                    UNSAFE_VIDEO_METADATA
                </div>
                <div class="terminal-pre danger">
                    ${Object.entries(data.unsafe || {}).length
                        ? Object.entries(data.unsafe).map(([k,v]) =>
                            `<div><span style="color:#ff00ff">&gt;</span> ${escapeHtml(k)}: ${escapeHtml(v)}</div>`
                          ).join("")
                        : "<div>// NO_UNSAFE_TAGS_FOUND</div>"
                    }
                </div>
            </div>
            <div class="space-y-2">
                <div class="font-headline text-[10px] tracking-widest text-[#00ffee] uppercase mb-2">
                    SAFE_VIDEO_METADATA
                </div>
                <div class="terminal-pre">
                    ${Object.entries(data.safe || {}).length
                        ? Object.entries(data.safe).map(([k,v]) =>
                            `<div><span style="color:#00ffee">&gt;</span> ${escapeHtml(k)}: ${escapeHtml(v)}</div>`
                          ).join("")
                        : "<div>// NO_SAFE_TAGS_FOUND</div>"
                    }
                </div>
            </div>
        </section>
    `;

    // Clean video download action
    html += `
        <section class="col-span-12 text-center fade-in">
            <button onclick="runVideoClean()"
                    id="videoCleanBtn"
                    class="download-btn magenta cursor-pointer border-0">
                <span class="material-symbols-outlined" style="font-variation-settings:'FILL' 1">layers_clear</span>
                Strip_Video_Metadata &amp; Download
            </button>
            <div id="videoCleanResult" class="mt-4"></div>
        </section>
    `;

    html += `</div>`;
    return html;
}

// ── Video clean (from results view) ──────────────────────────────────────────
function runVideoClean() {
    const btn  = document.getElementById("videoCleanBtn");
    const resEl = document.getElementById("videoCleanResult");
    const file = document.getElementById("videoInput")?.files[0];
    if (!file) { resEl.innerHTML = `<p class="font-mono text-xs text-[#ff0033] uppercase">No video file in memory. Re-upload and clean.</p>`; return; }

    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> Processing video…`;
    resEl.innerHTML = `<p class="font-mono text-xs text-[#839491] uppercase">Stripping metadata via ffmpeg…</p>`;

    const form = new FormData();
    form.append("video", file);

    fetch("/clean_video", { method: "POST", body: form })
        .then(r => r.json())
        .then(data => {
            if (data.error) throw new Error(data.error);
            resEl.innerHTML = `
                <a class="download-btn magenta"
                   href="/download/${encodeURIComponent(data.file)}"
                   target="_blank">
                    <span class="material-symbols-outlined" style="font-variation-settings:'FILL' 1">download</span>
                    Download_Clean_Video.mp4
                </a>`;
        })
        .catch(err => {
            resEl.innerHTML = `<p class="font-mono text-xs text-[#ff0033] uppercase">${escapeHtml(err.message)}</p>`;
        })
        .finally(() => {
            btn.disabled = false;
            btn.innerHTML = `<span class="material-symbols-outlined" style="font-variation-settings:'FILL' 1">layers_clear</span> Strip_Video_Metadata &amp; Download`;
        });
}

// ── Main action dispatcher ────────────────────────────────────────────────────
function runAction() {
    if (mode === "batch") {
        runBatch();
        return;
    }
    if (mode === "video") {
        runVideoScan();
        return;
    }
    runSingleImage();
}

function runSingleImage() {
    const fileInput = document.getElementById("imageInput");
    const file = fileInput?.files[0];

    if (!file) { showError("NO_FILE_SELECTED — upload an image first."); return; }

    const allowed = ["image/jpeg", "image/png", "image/webp", "image/heic", "image/heif"];
    if (!allowed.includes(file.type)) {
        showError(`UNSUPPORTED_FORMAT: ${file.type} — use JPEG, PNG, WebP or HEIC.`);
        return;
    }

    const formData = new FormData();
    formData.append("image", file);

    let endpoint = `/${mode}`;

    // Clean mode: selective params
    if (mode === "clean") {
        const gps     = document.getElementById("tog-gps")?.checked     ?? true;
        const device  = document.getElementById("tog-device")?.checked  ?? true;
        const ts      = document.getElementById("tog-timestamp")?.checked?? true;
        const serial  = document.getElementById("tog-serial")?.checked   ?? true;

        const allOn = gps && device && ts && serial;
        if (allOn) {
            endpoint = `/clean`;
        } else {
            endpoint = `/clean?selective=true&strip_gps=${gps}&strip_device=${device}&strip_timestamp=${ts}&strip_serial=${serial}`;
        }
    }

    setLoading(true);
    document.getElementById("output").innerHTML = "";

    fetch(endpoint, { method: "POST", body: formData })
        .then(res => {
            if (!res.ok) return res.json().then(e => { throw new Error(e.error || `SERVER_ERROR_${res.status}`); });
            return res.json();
        })
        .then(data => {
            if (data.error) throw new Error(data.error);

            let html = "";
            if (mode === "analyze")       html = buildAnalyzeHTML(data);
            else if (mode === "clean")    html = buildCleanHTML(data);
            else if (mode === "generate") html = buildGenerateHTML(data);

            document.getElementById("output").innerHTML = html;
            setStatus("SCAN_COMPLETE", "#00ffee");

            // Update exiftool badge
            if (data.exiftool_available !== undefined) {
                const badge = document.getElementById("exiftoolBadge");
                if (badge) {
                    badge.textContent = data.exiftool_available ? "ENGINE: EXIFTOOL ✓" : "ENGINE: PILLOW";
                    badge.style.color = data.exiftool_available ? "#00ffee" : "#ffaa00";
                    badge.style.borderColor = data.exiftool_available ? "#00ffee33" : "#ffaa0033";
                }
            }
        })
        .catch(err => {
            showError(err.message || "UNKNOWN_ERROR");
            console.error(err);
        })
        .finally(() => setLoading(false));
}

async function runBatch() {
    const input = document.getElementById("batchInput");
    const files = input?.files;

    if (!files || files.length === 0) {
        showError("NO_FILES_SELECTED — drop images into the batch zone first.");
        return;
    }

    setLoading(true);
    document.getElementById("output").innerHTML = "";

    // Animate rows as "scanning"
    [...files].forEach((_, i) => {
        const row = document.getElementById(`brow-${i}`);
        const status = document.getElementById(`bstatus-${i}`);
        const score  = document.getElementById(`bscore-${i}`);
        if (row)    row.classList.add("scanning");
        if (status) status.textContent = "SCANNING";
        if (score)  score.textContent  = "..";
    });

    // Progress bar active
    const progressBar  = document.getElementById("batchProgress");
    const progressFill = document.getElementById("batchProgressFill");
    if (progressBar)  progressBar.classList.add("active");
    if (progressFill) progressFill.style.width = "10%";

    const formData = new FormData();
    [...files].forEach(f => formData.append("files[]", f));

    setStatus("BATCH_SCANNING...", "#00ffee");

    try {
        if (progressFill) progressFill.style.width = "40%";

        const res  = await fetch("/batch", { method: "POST", body: formData });
        const data = await res.json();

        if (!res.ok || data.error) throw new Error(data.error || `SERVER_ERROR_${res.status}`);

        if (progressFill) progressFill.style.width = "90%";

        // Update rows with real results
        (data.results || []).forEach((r, i) => {
            const row    = document.getElementById(`brow-${i}`);
            const status = document.getElementById(`bstatus-${i}`);
            const score  = document.getElementById(`bscore-${i}`);

            if (!row) return;
            row.classList.remove("scanning");

            if (r.error) {
                row.classList.add("error-row");
                if (status) status.textContent = "ERROR";
                if (score)  { score.textContent = "!"; score.style.color = "#ff0033"; }
                return;
            }

            const c = riskColor(r.risk_score);
            const levelClass = r.risk_level === "CRITICAL" ? "done-critical"
                             : r.risk_level === "HIGH"     ? "done-high"
                             : r.risk_level === "MEDIUM"   ? "done-medium"
                             :                               "done-low";
            row.classList.add(levelClass);
            if (score)  { score.textContent = r.risk_score; score.style.color = c; }
            if (status) { status.textContent = r.risk_level; status.style.color = c; }
        });

        if (progressFill) progressFill.style.width = "100%";
        if (progressBar)  progressBar.classList.remove("active");

        document.getElementById("output").innerHTML = buildBatchHTML(data);
        setStatus("BATCH_COMPLETE", "#00ffee");

    } catch (err) {
        showError(err.message || "BATCH_PROCESSING_FAILED");
        if (progressFill) progressFill.style.width = "0%";
        if (progressBar)  progressBar.classList.remove("active");
    } finally {
        setLoading(false);
    }
}

function runVideoScan() {
    const file = document.getElementById("videoInput")?.files[0];

    if (!file) { showError("NO_VIDEO_SELECTED — drop a video file first."); return; }

    const formData = new FormData();
    formData.append("video", file);

    setLoading(true);
    document.getElementById("output").innerHTML = "";

    fetch("/analyze_video", { method: "POST", body: formData })
        .then(res => {
            if (!res.ok) return res.json().then(e => { throw new Error(e.error || `SERVER_ERROR_${res.status}`); });
            return res.json();
        })
        .then(data => {
            if (data.error) throw new Error(data.error);
            document.getElementById("output").innerHTML = buildVideoHTML(data);
            setStatus("VIDEO_SCAN_COMPLETE", "#ff00ff");
        })
        .catch(err => {
            showError(err.message || "VIDEO_SCAN_FAILED");
        })
        .finally(() => setLoading(false));
}