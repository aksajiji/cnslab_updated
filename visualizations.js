/* =========================================================
   Interactive Cryptography Lab
   Final Integrated visualizations.js

   Handles:
   - algorithm-specific visualization rendering
   - step-by-step panels
   - focused step display
   - previous / next / autoplay controls
   - educational mode behavior
   ========================================================= */

(() => {
  const stageEl = document.getElementById("visualizationStage");
  const stepListEl = document.getElementById("stepVisualization");
  const stepCounterEl = document.getElementById("visualStepCounter");
  const visualizationTypeEl = document.getElementById("visualizationType");

  const prevBtn = document.getElementById("stepPrevBtn");
  const nextBtn = document.getElementById("stepNextBtn");
  const autoBtn = document.getElementById("stepAutoBtn");

  const liveRegion = document.getElementById("liveRegion");

  const state = {
    process: null,
    steps: [],
    currentStepIndex: 0,
    educationalMode: true,
    autoTimer: null,
    autoInterval: 1800
  };

  /* =========================================================
     Helpers
     ========================================================= */
  function escapeHTML(str = "") {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function nl2br(str = "") {
    return escapeHTML(str).replace(/\n/g, "<br>");
  }

  function announce(message) {
    if (liveRegion) liveRegion.textContent = message;
  }

  function algorithmTitleFromId(id) {
    return window.THEORY_DATA?.[id]?.title || id || "Algorithm";
  }

  function stopAutoplay() {
    if (state.autoTimer) {
      clearInterval(state.autoTimer);
      state.autoTimer = null;
    }
    if (autoBtn) autoBtn.textContent = "Auto Play";
  }

  function updateCounter() {
    const total = state.steps.length;
    const current = total ? state.currentStepIndex + 1 : 0;

    if (stepCounterEl) {
      stepCounterEl.textContent = `${current} / ${total}`;
    }

    const visType =
      state.process?.visualization?.title ||
      state.process?.visualization?.type ||
      "Awaiting Input";

    if (visualizationTypeEl) {
      visualizationTypeEl.textContent = total || state.process ? visType : "Awaiting Input";
    }
  }

  function createEmptyState() {
    return `
      <div class="empty-state">
        <div class="empty-state-icon">
          <svg viewBox="0 0 24 24">
            <path d="M12 3 4 7v5c0 5 3.4 9.74 8 11 4.6-1.26 8-6 8-11V7l-8-4Z" fill="currentColor" opacity=".25"/>
            <path d="M12 3 4 7v5c0 5 3.4 9.74 8 11 4.6-1.26 8-6 8-11V7l-8-4Z" fill="none" stroke="currentColor" stroke-width="1.7"/>
            <path d="M9.5 12.2 11.3 14l3.8-4.2" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <h4>No Visualization Yet</h4>
        <p>Run encryption or decryption to see algorithm-specific transformations, mappings, grids, matrices, and process steps.</p>
      </div>
    `;
  }

  function renderGenericBlocks(blocks = []) {
    if (!blocks.length) {
      return `
        <div class="result-card" style="margin-bottom:0;">
          <h4>Visualization</h4>
          <p>No specialized visual blocks are available for this output yet.</p>
        </div>
      `;
    }

    return `
      <div style="display:grid; gap:0.75rem;">
        ${blocks.map(block => `
          <div class="result-card" style="margin-bottom:0;">
            <h4>${escapeHTML(block.label)}</h4>
            <div class="code-output">${nl2br(block.value)}</div>
          </div>
        `).join("")}
      </div>
    `;
  }

  function renderFocusStepCard() {
    if (!state.steps.length) return "";

    const step = state.steps[state.currentStepIndex];
    if (!step) return "";

    return `
      <div class="step-card" style="margin-bottom:1rem; border-color: var(--border-strong); box-shadow: 0 0 0 1px rgba(0,229,255,0.06) inset;">
        <div class="step-title">Focused Step ${state.currentStepIndex + 1}: ${escapeHTML(step.title)}</div>
        <div class="step-body">
          <div>${nl2br(step.body)}</div>
          ${
            step.mappings?.length
              ? `<div class="mapping-row">
                  ${step.mappings.map(m => `<span class="mapping-chip">${escapeHTML(m)}</span>`).join("")}
                 </div>`
              : ""
          }
        </div>
      </div>
    `;
  }

  function renderVisualTable(rows = [], extra = null, title = "") {
    const maxCols = Math.max(0, ...rows.map(r => r.values?.length || 0));

    const table = `
      <div style="overflow:auto;">
        <table class="visual-table">
          <tbody>
            ${rows.map(row => `
              <tr>
                <th style="min-width:130px;">${escapeHTML(row.label)}</th>
                ${Array.from({ length: maxCols }, (_, i) => {
                  const value = row.values?.[i] ?? "";
                  return `<td>${escapeHTML(value)}</td>`;
                }).join("")}
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    let extraHtml = "";
    if (extra?.plaintextAlphabet?.length && extra?.cipherAlphabet?.length) {
      extraHtml = `
        <div style="margin-top:1rem; display:grid; gap:0.75rem;">
          <div class="result-card" style="margin-bottom:0;">
            <h4>Plaintext Alphabet</h4>
            <div class="code-output">${escapeHTML(extra.plaintextAlphabet.join(" "))}</div>
          </div>
          <div class="result-card" style="margin-bottom:0;">
            <h4>Cipher Alphabet</h4>
            <div class="code-output">${escapeHTML(extra.cipherAlphabet.join(" "))}</div>
          </div>
        </div>
      `;
    }

    return `
      ${title ? `<div class="result-card" style="margin-bottom:1rem;"><h4>${escapeHTML(title)}</h4><p>Tabular transformation view.</p></div>` : ""}
      ${table}
      ${extraHtml}
    `;
  }

  function renderPlayfairVisualization(vis) {
    const matrixTable = `
      <div style="overflow:auto;">
        <table class="visual-table" style="max-width:420px; margin:0 auto;">
          <tbody>
            ${vis.matrix.map(row => `
              <tr>
                ${row.map(cell => `<td><strong>${escapeHTML(cell)}</strong></td>`).join("")}
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    const digraphCards = `
      <div style="display:grid; gap:0.75rem; margin-top:1rem;">
        ${vis.digraphs.map((d, idx) => `
          <div class="result-card" style="margin-bottom:0;">
            <h4>Digraph ${idx + 1}</h4>
            <div class="code-output">${escapeHTML(d.input)} → ${escapeHTML(d.output)}</div>
            <p style="margin-top:0.35rem;">Rule used: <strong>${escapeHTML(d.rule)}</strong></p>
          </div>
        `).join("")}
      </div>
    `;

    return `
      <div class="result-card" style="margin-bottom:1rem;">
        <h4>${escapeHTML(vis.title || "Playfair Visualization")}</h4>
        <p>The matrix below determines how each digraph is transformed using row, column, or rectangle rules.</p>
      </div>
      ${matrixTable}
      ${digraphCards}
    `;
  }

  function renderHillMatrix(matrix, heading) {
    return `
      <div>
        <h4 style="margin-bottom:0.6rem; color:var(--accent-2);">${escapeHTML(heading)}</h4>
        <div class="matrix-grid">
          ${matrix.map(row => `
            <div class="matrix-row">
              ${row.map(cell => `<div class="matrix-cell">${escapeHTML(String(cell))}</div>`).join("")}
            </div>
          `).join("")}
        </div>
      </div>
    `;
  }

  function renderHillVisualization(vis) {
    const blockTable = `
      <div style="overflow:auto; margin-top:1rem;">
        <table class="visual-table">
          <thead>
            <tr>
              <th>Block</th>
              <th>Input Vector</th>
              <th>Output Vector</th>
              <th>Output</th>
            </tr>
          </thead>
          <tbody>
            ${vis.blocks.map(block => `
              <tr>
                <td>${escapeHTML(block.input)}</td>
                <td>[${escapeHTML(block.vector.join(", "))}]</td>
                <td>[${escapeHTML(block.outputVector.join(", "))}]</td>
                <td>${escapeHTML(block.output)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    `;

    return `
      <div class="result-card" style="margin-bottom:1rem;">
        <h4>${escapeHTML(vis.title || "Hill Cipher Visualization")}</h4>
        <p>Each plaintext block becomes a vector and is multiplied by the active matrix modulo 26.</p>
      </div>

      <div style="display:grid; gap:1rem;">
        ${renderHillMatrix(vis.matrix, "Key Matrix")}
        ${vis.inverseMatrix ? renderHillMatrix(vis.inverseMatrix, "Inverse Matrix (mod 26)") : ""}
        ${renderHillMatrix(vis.usedMatrix, "Matrix Used In Current Operation")}
      </div>

      ${blockTable}
    `;
  }

  function renderRailFenceVisualization(vis) {
    return `
      <div class="result-card" style="margin-bottom:1rem;">
        <h4>${escapeHTML(vis.title || "Rail Fence Visualization")}</h4>
        <p>Zigzag arrangement over <strong>${escapeHTML(String(vis.rails))}</strong> rail(s).</p>
      </div>
      <div class="rail-visual">
        ${vis.rows.map((row, i) => `
          <div class="rail-row"><strong>Rail ${i + 1}:</strong> ${escapeHTML(row)}</div>
        `).join("")}
      </div>
    `;
  }

  function renderColumnarVisualization(vis) {
    const headerRow = vis.keyword.split("").map(ch => `<th>${escapeHTML(ch)}</th>`).join("");
    const gridRows = vis.grid.map(row => `
      <tr>${row.map(ch => `<td>${escapeHTML(ch)}</td>`).join("")}</tr>
    `).join("");

    const order = vis.sortedOrder.map((item, idx) => `
      <span class="mapping-chip">${idx + 1}: ${escapeHTML(item.letter)} (Col ${item.index + 1})</span>
    `).join("");

    return `
      <div class="result-card" style="margin-bottom:1rem;">
        <h4>${escapeHTML(vis.title || "Columnar Visualization")}</h4>
        <p>The keyword defines the order in which columns are read or reconstructed.</p>
      </div>

      <div class="mapping-row" style="margin-bottom:1rem;">
        ${order}
      </div>

      <div style="overflow:auto;">
        <table class="visual-table">
          <thead>
            <tr>${headerRow}</tr>
          </thead>
          <tbody>
            ${gridRows}
          </tbody>
        </table>
      </div>
    `;
  }

  function renderVisualizationBody(vis) {
    if (!vis) {
      return `
        <div class="result-card" style="margin-bottom:0;">
          <h4>No Specific Visualization Data</h4>
          <p>This algorithm returned process steps, but no specialized visual object was provided.</p>
        </div>
      `;
    }

    switch (vis.type) {
      case "table":
        return renderVisualTable(vis.rows || [], vis.extra || null, vis.title || "");

      case "playfair":
        return renderPlayfairVisualization(vis);

      case "hill":
        return renderHillVisualization(vis);

      case "railfence":
        return renderRailFenceVisualization(vis);

      case "columnar":
        return renderColumnarVisualization(vis);

      case "generic":
      default:
        return `
          <div class="result-card" style="margin-bottom:1rem;">
            <h4>${escapeHTML(vis.title || "Algorithm Visualization")}</h4>
            <p>General process view for the selected algorithm.</p>
          </div>
          ${renderGenericBlocks(vis.blocks || [])}
        `;
    }
  }

  function renderStage() {
    if (!stageEl) return;

    if (!state.process) {
      stageEl.innerHTML = createEmptyState();
      return;
    }

    const algorithmName = algorithmTitleFromId(state.process.summary?.algorithm);
    const mode = state.process.summary?.mode || "encrypt";
    const keySummary = state.process.summary?.keySummary || "No key summary available";

    const focusCard = state.educationalMode
      ? renderFocusStepCard()
      : `
          <div class="result-card" style="margin-bottom:1rem;">
            <h4>Educational Mode Disabled</h4>
            <p>The visualization remains visible, but detailed focused explanation is minimized.</p>
          </div>
        `;

    stageEl.innerHTML = `
      <div class="result-card" style="margin-bottom:1rem;">
        <h4>${escapeHTML(algorithmName)} — ${escapeHTML(mode[0].toUpperCase() + mode.slice(1))}</h4>
        <p><strong>Key Info:</strong> ${escapeHTML(keySummary)}</p>
      </div>

      ${focusCard}
      ${renderVisualizationBody(state.process.visualization)}
    `;
  }

  function renderSteps() {
    if (!stepListEl) return;

    if (!state.process || !state.steps.length) {
      stepListEl.innerHTML = "";
      return;
    }

    if (!state.educationalMode) {
      stepListEl.innerHTML = `
        <div class="step-card">
          <div class="step-title">Educational Mode Hidden</div>
          <div class="step-body">
            Detailed step cards are hidden while Educational Mode is turned off.
          </div>
        </div>
      `;
      return;
    }

    stepListEl.innerHTML = state.steps.map((step, idx) => {
      const isActive = idx === state.currentStepIndex;
      return `
        <div class="step-card"
             data-step-index="${idx}"
             style="${isActive ? "border-color: var(--border-strong); box-shadow: 0 0 0 1px rgba(0,229,255,0.06) inset;" : ""}">
          <div class="step-title">Step ${idx + 1}: ${escapeHTML(step.title)}</div>
          <div class="step-body">
            <div>${nl2br(step.body)}</div>
            ${
              step.mappings?.length
                ? `<div class="mapping-row">
                    ${step.mappings.map(m => `<span class="mapping-chip">${escapeHTML(m)}</span>`).join("")}
                   </div>`
                : ""
            }
          </div>
        </div>
      `;
    }).join("");

    stepListEl.querySelectorAll("[data-step-index]").forEach(card => {
      card.addEventListener("click", () => {
        const idx = Number(card.getAttribute("data-step-index"));
        if (!Number.isNaN(idx)) {
          setStep(idx);
        }
      });
    });
  }

  function renderAll() {
    updateCounter();
    renderStage();
    renderSteps();
  }

  function setStep(index) {
    if (!state.steps.length) return;
    state.currentStepIndex = Math.max(0, Math.min(index, state.steps.length - 1));
    renderAll();
    announce(`Visualization step ${state.currentStepIndex + 1} of ${state.steps.length}`);
  }

  function nextStep() {
    if (!state.steps.length) return;

    if (state.currentStepIndex < state.steps.length - 1) {
      setStep(state.currentStepIndex + 1);
    } else {
      stopAutoplay();
    }
  }

  function prevStep() {
    if (!state.steps.length) return;

    if (state.currentStepIndex > 0) {
      setStep(state.currentStepIndex - 1);
    }
  }

  function toggleAutoplay() {
    if (!state.steps.length) return;

    if (state.autoTimer) {
      stopAutoplay();
      announce("Autoplay stopped");
      return;
    }

    if (autoBtn) autoBtn.textContent = "Stop Auto";
    announce("Autoplay started");

    state.autoTimer = setInterval(() => {
      if (state.currentStepIndex >= state.steps.length - 1) {
        stopAutoplay();
      } else {
        setStep(state.currentStepIndex + 1);
      }
    }, state.autoInterval);
  }

  function clear() {
    stopAutoplay();
    state.process = null;
    state.steps = [];
    state.currentStepIndex = 0;
    updateCounter();

    if (stageEl) stageEl.innerHTML = createEmptyState();
    if (stepListEl) stepListEl.innerHTML = "";
  }

  function setEducationalMode(enabled) {
    state.educationalMode = !!enabled;
    renderAll();
  }

  function loadProcess(processResult, options = {}) {
    stopAutoplay();

    state.process = processResult || null;
    state.steps = processResult?.steps || [];
    state.currentStepIndex = 0;

    if (typeof options.educationalMode === "boolean") {
      state.educationalMode = options.educationalMode;
    }

    renderAll();

    const algorithmName = algorithmTitleFromId(processResult?.summary?.algorithm);
    if (processResult) {
      announce(`${algorithmName} visualization loaded`);
    }
  }

  function bindControls() {
    prevBtn?.addEventListener("click", prevStep);
    nextBtn?.addEventListener("click", nextStep);
    autoBtn?.addEventListener("click", toggleAutoplay);
  }

  function getState() {
    return { ...state };
  }

  /* =========================================================
     Public API
     ========================================================= */
  window.CryptoVisuals = {
    loadProcess,
    clear,
    nextStep,
    prevStep,
    toggleAutoplay,
    stopAutoplay,
    setEducationalMode,
    setStep,
    getState,
    renderAll
  };

  bindControls();
  clear();
})();