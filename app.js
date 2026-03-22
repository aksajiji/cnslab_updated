/* =========================================================
   Interactive Cryptography Lab
   Updated Final app.js

   Handles:
   - theme toggle
   - segmented view navigation
   - search
   - algorithm selection
   - playground processing
   - theory / formula / security updates
   - output format hints
   - algorithm workflow / solving steps
   - key generation / parameter generation
   - use last output as input
   - compare mode
   - frequency analysis
   - brute force demo
   - attack simulator
   - dedicated Diffie–Hellman key exchange view
   ========================================================= */

(() => {
  "use strict";

  /* =========================================================
     DOM References
     ========================================================= */
  const html = document.documentElement;
  const liveRegion = document.getElementById("liveRegion");

  // Header
  const themeToggle = document.getElementById("themeToggle");
  const themeText = themeToggle?.querySelector(".theme-text");
  const algorithmSearch = document.getElementById("algorithmSearch");
  const clearSearchBtn = document.getElementById("clearSearchBtn");
  const searchResults = document.getElementById("searchResults");

  // View switching
  const sectionTabs = Array.from(document.querySelectorAll(".section-tab"));
  const appViews = Array.from(document.querySelectorAll(".app-view"));
  const featureNavCards = Array.from(document.querySelectorAll("[data-jump-view]"));

  // Algorithm explorer + selector
  const algorithmSelect = document.getElementById("algorithmSelect");
  const algorithmCards = Array.from(document.querySelectorAll(".algo-card"));

  // Mode
  const modeButtons = Array.from(document.querySelectorAll(".mode-btn"));
  const educationalModeToggle = document.getElementById("educationalModeToggle");

  // Input/output
  const inputText = document.getElementById("inputText");
  const outputText = document.getElementById("outputText");
  const encryptBtn = document.getElementById("encryptBtn");
  const decryptBtn = document.getElementById("decryptBtn");
  const clearBtn = document.getElementById("clearBtn");
  const copyOutputBtn = document.getElementById("copyOutputBtn");
  const generateKeysBtn = document.getElementById("generateKeysBtn");
  const useOutputAsInputBtn = document.getElementById("useOutputAsInputBtn");

  // Status/meta
  const operationStatus = document.getElementById("operationStatus");
  const characterCount = document.getElementById("characterCount");
  const currentModeLabel = document.getElementById("currentModeLabel");
  const quickSummaryList = document.getElementById("quickSummaryList");
  const outputFormatHint = document.getElementById("outputFormatHint");

  // Workflow / computation panel
  const algorithmWorkflowPanel = document.getElementById("algorithmWorkflowPanel");

  // Snapshot panel
  const selectedCategory = document.getElementById("selectedCategory");
  const selectedType = document.getElementById("selectedType");
  const difficultyLabel = document.getElementById("difficultyLabel");
  const difficultyFill = document.getElementById("difficultyFill");
  const difficultyDescription = document.getElementById("difficultyDescription");
  const algorithmPreviewTitle = document.getElementById("algorithmPreviewTitle");
  const algorithmPreviewText = document.getElementById("algorithmPreviewText");

  // Formula section
  const encryptionFormula = document.getElementById("encryptionFormula");
  const decryptionFormula = document.getElementById("decryptionFormula");
  const formulaVariables = document.getElementById("formulaVariables");
  const workedExample = document.getElementById("workedExample");
  const formulaGrid = document.querySelector(".formula-grid");

  // Theory/security panel
  const theoryTitle = document.getElementById("theoryTitle");
  const theoryDefinition = document.getElementById("theoryDefinition");
  const theoryType = document.getElementById("theoryType");
  const theoryCategory = document.getElementById("theoryCategory");
  const theoryHistory = document.getElementById("theoryHistory");
  const theoryEncryptionSteps = document.getElementById("theoryEncryptionSteps");
  const theoryDecryptionSteps = document.getElementById("theoryDecryptionSteps");
  const mathExplanation = document.getElementById("mathExplanation");
  const detailedExampleBox = document.getElementById("detailedExampleBox");
  const algorithmNotesBox = document.getElementById("algorithmNotesBox");

  const advantagesList = document.getElementById("advantagesList");
  const limitationsList = document.getElementById("limitationsList");
  const securityIssuesList = document.getElementById("securityIssuesList");
  const realWorldApplications = document.getElementById("realWorldApplications");

  const securityKeySize = document.getElementById("securityKeySize");
  const securityBlockSize = document.getElementById("securityBlockSize");
  const securityLevel = document.getElementById("securityLevel");
  const securityStatus = document.getElementById("securityStatus");
  const securityNote = document.getElementById("securityNote");
  const securityWarningList = document.getElementById("securityWarningList");
  const securityCompareNotes = document.getElementById("securityCompareNotes");

  // Compare mode
  const compareInput = document.getElementById("compareInput");
  const compareBtn = document.getElementById("compareBtn");
  const compareResults = document.getElementById("compareResults");

  // Frequency analysis
  const frequencyInput = document.getElementById("frequencyInput");
  const analyzeFrequencyBtn = document.getElementById("analyzeFrequencyBtn");
  const frequencyCanvas = document.getElementById("frequencyCanvas");
  const frequencySummary = document.getElementById("frequencySummary");

  // Brute force
  const bruteforceInput = document.getElementById("bruteforceInput");
  const bruteforceBtn = document.getElementById("bruteforceBtn");
  const bruteforceResults = document.getElementById("bruteforceResults");

  // Attack simulator
  const attackMode = document.getElementById("attackMode");
  const runAttackBtn = document.getElementById("runAttackBtn");
  const attackResults = document.getElementById("attackResults");

  // DH module
  const dhPrime = document.getElementById("dhPrime");
  const dhGenerator = document.getElementById("dhGenerator");
  const dhAlicePrivate = document.getElementById("dhAlicePrivate");
  const dhBobPrivate = document.getElementById("dhBobPrivate");
  const dhSpeed = document.getElementById("dhSpeed");
  const dhGenerateBtn = document.getElementById("dhGenerateBtn");

  const dhStartBtn = document.getElementById("dhStartBtn");
  const dhNextBtn = document.getElementById("dhNextBtn");
  const dhResetBtn = document.getElementById("dhResetBtn");

  const dhAlicePrivateView = document.getElementById("dhAlicePrivateView");
  const dhBobPrivateView = document.getElementById("dhBobPrivateView");
  const dhAlicePublicView = document.getElementById("dhAlicePublicView");
  const dhBobPublicView = document.getElementById("dhBobPublicView");
  const dhExchangeMessage = document.getElementById("dhExchangeMessage");
  const dhFormulaA = document.getElementById("dhFormulaA");
  const dhFormulaB = document.getElementById("dhFormulaB");
  const dhSharedSecret = document.getElementById("dhSharedSecret");

  const eduAccordions = Array.from(document.querySelectorAll(".edu-accordion"));

  /* =========================================================
     State
     ========================================================= */
  const state = {
    currentView: "overviewView",
    currentAlgorithm: algorithmSelect?.value || "caesar",
    currentMode: "encrypt",
    educationalMode: true,
    lastProcess: null,
    searchMatches: [],
    processing: false,
    dhPhase: 0,
    dhTimer: null
  };

  /* =========================================================
     Output format hints
     ========================================================= */
  const OUTPUT_HINTS = {
    caesar: {
      encrypt: "Encryption output is alphabetic ciphertext. You can paste it back directly and switch to Decrypt.",
      decrypt: "Decryption expects alphabetic ciphertext and the same shift value."
    },
    monoalphabetic: {
      encrypt: "Encryption output is alphabetic ciphertext. Use the same substitution alphabet for decryption.",
      decrypt: "Decryption expects alphabetic ciphertext and the exact same substitution alphabet."
    },
    affine: {
      encrypt: "Encryption output is alphabetic ciphertext. Use the same values of a and b during decryption.",
      decrypt: "Decryption expects alphabetic ciphertext and a valid affine key where gcd(a,26)=1."
    },
    playfair: {
      encrypt: "Encryption output is digraph-based ciphertext. Use the same keyword for decryption.",
      decrypt: "Decryption expects Playfair ciphertext and the same keyword matrix."
    },
    vigenere: {
      encrypt: "Encryption output is alphabetic ciphertext. Use the same keyword for decryption.",
      decrypt: "Decryption expects ciphertext aligned with the same repeated keyword."
    },
    hill: {
      encrypt: "Encryption output is normalized alphabetic ciphertext. Use the same invertible matrix for decryption.",
      decrypt: "Decryption expects ciphertext produced with the same matrix key."
    },
    railfence: {
      encrypt: "Encryption output is transposed text. Paste it back with the same rail count for decryption.",
      decrypt: "Decryption expects Rail Fence ciphertext and the same number of rails."
    },
    columnar: {
      encrypt: "Encryption output is column-reordered text. Use the same keyword to decrypt it.",
      decrypt: "Decryption expects ciphertext produced from the same columnar keyword."
    },
    des: {
      encrypt: "Encryption output is hexadecimal text from an educational DES-style block demo. Paste the exact hex back for decryption.",
      decrypt: "Decryption expects DES-style hexadecimal output and the same secret key."
    },
    "3des": {
      encrypt: "Encryption output is hexadecimal text from an educational 3DES-style demo. Paste the exact hex back for decryption.",
      decrypt: "Decryption expects 3DES-style hexadecimal output and the same secret key."
    },
    aes: {
      encrypt: "Encryption output format is Base64IV:Base64Ciphertext. Use Use Last Output or paste the exact string back for decryption. AES works best on localhost or HTTPS.",
      decrypt: "Decryption expects the exact AES format Base64IV:Base64Ciphertext and the same secret."
    },
    rc4: {
      encrypt: "Encryption output is hexadecimal ciphertext. Paste the exact hex back and use the same key for decryption.",
      decrypt: "Decryption expects hexadecimal RC4 ciphertext and the same secret key."
    },
    rsa: {
      encrypt: "Encryption output is a series of space-separated integers. Paste the exact integer blocks back for decryption.",
      decrypt: "Decryption expects space-separated integer ciphertext blocks and the RSA private key."
    },
    elgamal: {
      encrypt: "Encryption output looks like c1=...;data=1,2,3. Paste the exact structure back for decryption.",
      decrypt: "Decryption expects ciphertext in the exact form c1=...;data=... and requires y,x for the key field."
    },
    ecc: {
      encrypt: "Encryption output looks like C1=(x,y);DATA=hex. Paste the exact string back for decryption.",
      decrypt: "Decryption expects ciphertext in the exact form C1=(x,y);DATA=hex and curve parameters including d."
    }
  };

  /* =========================================================
     Workflow guides
     ========================================================= */
  const WORKFLOW_GUIDES = {
    caesar: [
      {
        title: "Convert letters to positions",
        text: "Each alphabetic letter is treated as a number from 0 to 25."
      },
      {
        title: "Apply a fixed shift",
        text: "Add the shift value during encryption or subtract it during decryption."
      },
      {
        title: "Wrap using modulo 26",
        text: "If the value goes beyond Z, it wraps back to A using mod 26."
      },
      {
        title: "Convert numbers back to letters",
        text: "The final numeric values are turned back into alphabetic output."
      }
    ],

    monoalphabetic: [
      {
        title: "Prepare a substitution alphabet",
        text: "Each standard alphabet letter is paired with one replacement letter."
      },
      {
        title: "Replace letters consistently",
        text: "The same plaintext letter always maps to the same ciphertext letter."
      },
      {
        title: "Build the inverse for decryption",
        text: "To decrypt, reverse the substitution mapping."
      },
      {
        title: "Interpret the weakness",
        text: "Because mappings stay fixed, frequency and pattern analysis remain effective."
      }
    ],

    affine: [
      {
        title: "Map letters to numbers",
        text: "Letters are converted into numbers from 0 to 25."
      },
      {
        title: "Apply the affine formula",
        text: "Encryption uses ax + b modulo 26."
      },
      {
        title: "Use the modular inverse for decryption",
        text: "Decryption uses a⁻¹(x - b) modulo 26."
      },
      {
        title: "Check key validity",
        text: "Parameter a must be invertible modulo 26, or the cipher cannot be decrypted."
      }
    ],

    playfair: [
      {
        title: "Build the 5×5 matrix",
        text: "The keyword generates the matrix used for digraph transformations."
      },
      {
        title: "Split text into digraphs",
        text: "The plaintext is processed in pairs, not as single letters."
      },
      {
        title: "Apply row / column / rectangle rules",
        text: "Each pair is transformed depending on how the two letters are positioned in the matrix."
      },
      {
        title: "Interpret the result",
        text: "The output comes from pair-based substitution, not simple single-letter shifting."
      }
    ],

    vigenere: [
      {
        title: "Repeat the keyword",
        text: "The keyword is repeated so each plaintext position gets a corresponding key letter."
      },
      {
        title: "Convert letters to numbers",
        text: "Both plaintext and keyword letters are mapped into 0–25 values."
      },
      {
        title: "Shift position by position",
        text: "Each plaintext position is shifted by the numeric value of its keyword letter."
      },
      {
        title: "Reverse the shift for decryption",
        text: "Subtract the key values from ciphertext positions to recover plaintext."
      }
    ],

    hill: [
      {
        title: "Group text into vectors",
        text: "Plaintext is split into blocks matching the dimensions of the matrix."
      },
      {
        title: "Multiply by the key matrix",
        text: "Each block vector is multiplied by the key matrix."
      },
      {
        title: "Reduce modulo 26",
        text: "All numeric results are reduced mod 26 before conversion back to letters."
      },
      {
        title: "Use the inverse matrix to decrypt",
        text: "Decryption works by multiplying ciphertext vectors by the inverse matrix modulo 26."
      }
    ],

    railfence: [
      {
        title: "Write characters in zigzag form",
        text: "The message is written diagonally down and up across a chosen number of rails."
      },
      {
        title: "Read row by row",
        text: "The ciphertext is formed by reading the rail rows in order."
      },
      {
        title: "Reconstruct the pattern for decryption",
        text: "The zigzag structure is rebuilt, then characters are placed back into it."
      },
      {
        title: "Understand the weakness",
        text: "Only character positions are changed, so frequency and content patterns remain intact."
      }
    ],

    columnar: [
      {
        title: "Write text under a keyword",
        text: "The message is placed into a grid row by row beneath the keyword."
      },
      {
        title: "Sort columns by keyword order",
        text: "Columns are read based on the alphabetical order of the keyword letters."
      },
      {
        title: "Rebuild column lengths for decryption",
        text: "To decrypt, determine how many characters belong to each column."
      },
      {
        title: "Restore original column order",
        text: "Once columns are restored, the plaintext is read row by row."
      }
    ],

    des: [
      {
        title: "Split text into blocks",
        text: "Data is padded and divided into fixed-size blocks."
      },
      {
        title: "Run Feistel-style rounds",
        text: "Each block is processed through multiple educational Feistel rounds."
      },
      {
        title: "Mix halves with round keys",
        text: "Left and right halves are transformed using round-dependent key material."
      },
      {
        title: "Reverse the round order to decrypt",
        text: "The same general structure is used with reversed key order for decryption."
      }
    ],

    "3des": [
      {
        title: "Prepare the block",
        text: "The plaintext is padded and split into blocks."
      },
      {
        title: "Apply stage one",
        text: "A DES-style stage is applied using the first derived key."
      },
      {
        title: "Apply stage two and three",
        text: "A second and third DES-style transformation complete the educational triple process."
      },
      {
        title: "Reverse all stages to decrypt",
        text: "Decryption works by reversing the triple-stage flow."
      }
    ],

    aes: [
      {
        title: "Derive or import a key",
        text: "The provided secret is turned into a browser-side AES key."
      },
      {
        title: "Generate a random IV",
        text: "AES-GCM uses a random initialization vector so repeated encryptions differ."
      },
      {
        title: "Encrypt and authenticate",
        text: "AES-GCM protects both confidentiality and integrity."
      },
      {
        title: "Store IV with ciphertext",
        text: "Decryption requires both the ciphertext and the exact IV used during encryption."
      }
    ],

    rc4: [
      {
        title: "Initialize the state array",
        text: "RC4 starts with a 256-byte internal state."
      },
      {
        title: "Run key scheduling",
        text: "The key is used to shuffle the internal state."
      },
      {
        title: "Generate the keystream",
        text: "A pseudorandom keystream is produced one byte at a time."
      },
      {
        title: "XOR with input",
        text: "Encryption and decryption both use XOR between data bytes and the keystream."
      }
    ],

    rsa: [
      {
        title: "Use a public/private key pair",
        text: "Encryption uses the public key, while decryption uses the private key."
      },
      {
        title: "Convert message units to integers",
        text: "Plaintext bytes are treated as small numeric values in the educational demo."
      },
      {
        title: "Apply modular exponentiation",
        text: "Encryption computes M^e mod n and decryption computes C^d mod n."
      },
      {
        title: "Interpret the educational demo carefully",
        text: "Toy RSA keys make the arithmetic visible but are not secure for real use."
      }
    ],

    elgamal: [
      {
        title: "Choose group parameters",
        text: "ElGamal uses a prime modulus p, a generator g, and a public value y."
      },
      {
        title: "Use fresh randomness",
        text: "Each encryption chooses a random ephemeral value k."
      },
      {
        title: "Compute c1 and c2",
        text: "The ciphertext contains a public component and a masked data component."
      },
      {
        title: "Recover using the private key",
        text: "Decryption reconstructs the shared factor and removes it from the ciphertext."
      }
    ],

    ecc: [
      {
        title: "Choose curve parameters",
        text: "ECC depends on a finite-field elliptic curve, a base point, and public/private information."
      },
      {
        title: "Perform point multiplication",
        text: "Public and shared values are derived from repeated point addition and scalar multiplication."
      },
      {
        title: "Derive a shared point",
        text: "The demo uses the shared point to derive masking information for encryption."
      },
      {
        title: "Recover with the private scalar",
        text: "Decryption recomputes the shared point and reverses the masking process."
      }
    ]
  };

  /* =========================================================
     Utility Helpers
     ========================================================= */
  function announce(message) {
    if (liveRegion) liveRegion.textContent = message;
  }

  function escapeHTML(str = "") {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function titleCase(str = "") {
    return str ? str.charAt(0).toUpperCase() + str.slice(1) : "";
  }

  function orderedListToHTML(items = []) {
    return `<ol>${items.map(item => `<li>${escapeHTML(item)}</li>`).join("")}</ol>`;
  }

  function getTheory(algo) {
    return window.THEORY_DATA?.[algo] || null;
  }

  function getRootVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function setStatus(text, type = "") {
    if (!operationStatus) return;
    operationStatus.textContent = text;
    operationStatus.className = "meta-value";
    if (type) operationStatus.classList.add(type);
  }

  function setCharacterCount(text = "") {
    if (characterCount) {
      characterCount.textContent = String((text || "").length);
    }
  }

  function setButtonsBusy(isBusy, activeMode = "") {
    state.processing = isBusy;

    [encryptBtn, decryptBtn, clearBtn, copyOutputBtn, generateKeysBtn, useOutputAsInputBtn].forEach(btn => {
      if (btn) btn.disabled = isBusy;
    });

    if (encryptBtn) {
      encryptBtn.textContent = isBusy && activeMode === "encrypt" ? "Encrypting..." : "Encrypt";
    }

    if (decryptBtn) {
      decryptBtn.textContent = isBusy && activeMode === "decrypt" ? "Decrypting..." : "Decrypt";
    }
  }

  function showErrorCard(title, body) {
    return {
      result: "",
      summary: {
        algorithm: state.currentAlgorithm,
        mode: state.currentMode,
        keySummary: keySummaryFromObject(state.currentAlgorithm, collectKeys(state.currentAlgorithm))
      },
      steps: [
        { title, body }
      ],
      visualization: {
        type: "generic",
        title: "Error",
        blocks: [
          { label: "Problem", value: body }
        ]
      }
    };
  }

  function closeSearchResults() {
    if (!searchResults) return;
    searchResults.classList.add("hidden");
    searchResults.innerHTML = "";
  }

  function openSearchResults() {
    if (!searchResults) return;
    searchResults.classList.remove("hidden");
  }

  function randomUppercaseWord(length = 6) {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let out = "";
    for (let i = 0; i < length; i++) {
      out += chars[Math.floor(Math.random() * chars.length)];
    }
    return out;
  }

  function randomAlphaNum(length = 16) {
    const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let out = "";
    for (let i = 0; i < length; i++) {
      out += chars[Math.floor(Math.random() * chars.length)];
    }
    return out;
  }

  function shuffleString(str) {
    const arr = str.split("");
    for (let i = arr.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr.join("");
  }

  function getActiveFieldsForAlgorithm(algo) {
    return Array.from(document.querySelectorAll(`.key-set[data-algo="${algo}"] .field-control`));
  }

  /* =========================================================
     Theme
     ========================================================= */
  function syncThemeToggleText() {
    const theme = html.getAttribute("data-theme") || "dark";
    if (themeText) {
      themeText.textContent = theme === "dark" ? "Dark Mode" : "Light Mode";
    }
  }

  function toggleTheme() {
    const current = html.getAttribute("data-theme") || "dark";
    const next = current === "dark" ? "light" : "dark";
    html.setAttribute("data-theme", next);
    syncThemeToggleText();

    if (frequencyInput?.value?.trim()) {
      drawFrequencyChart(frequencyInput.value);
    }

    if (window.MathJax?.typesetPromise) {
      window.MathJax.typesetPromise().catch(() => {});
    }
  }

  /* =========================================================
     View Switching
     ========================================================= */
  function showView(viewId, opts = {}) {
    state.currentView = viewId;

    appViews.forEach(view => {
      view.classList.toggle("active", view.id === viewId);
    });

    sectionTabs.forEach(tab => {
      tab.classList.toggle("active", tab.dataset.viewTarget === viewId);
    });

    if (opts.scroll !== false) {
      document.querySelector(".app-container")?.scrollIntoView({
        behavior: "smooth",
        block: "start"
      });
    }

    announce(`Switched to ${viewId.replace("View", "")}`);
  }

  /* =========================================================
     Search System
     ========================================================= */
  function buildSearchIndex() {
    const theoryData = window.THEORY_DATA || {};

    const algorithmEntries = Object.entries(theoryData).map(([algo, item]) => ({
      type: "algorithm",
      algo,
      title: item.title,
      subtitle: `${item.category} • ${item.type}`,
      targetView: "playgroundView",
      searchBlob: [
        item.title,
        item.shortTitle,
        item.category,
        item.type,
        item.implementation,
        item.preview,
        item.definition,
        item.history,
        item.encFormula,
        item.decFormula,
        ...(item.searchTerms || []),
        ...(item.variables || []),
        ...(item.securityIssues || []),
        ...(item.advantages || []),
        ...(item.limitations || [])
      ].join(" ").toLowerCase()
    }));

    const sectionEntries = [
      {
        type: "section",
        title: "Overview",
        subtitle: "Platform introduction and quick start",
        targetView: "overviewView",
        searchBlob: "overview introduction quick start platform home summary"
      },
      {
        type: "section",
        title: "Algorithms",
        subtitle: "Card-based algorithm explorer",
        targetView: "algorithmsView",
        searchBlob: "algorithms explorer cards categories ciphers classical modern public key"
      },
      {
        type: "section",
        title: "Cryptography Playground",
        subtitle: "Encrypt, decrypt, formula section, visualization",
        targetView: "playgroundView",
        searchBlob: "playground encrypt decrypt formula formulas workspace step by step visualization try example input guidance generate keys output format"
      },
      {
        type: "section",
        title: "Attack Simulator",
        subtitle: "Brute force, frequency analysis, weakness demos",
        targetView: "attacksView",
        searchBlob: "attack simulator brute force frequency analysis keyword weakness known plaintext attacks"
      },
      {
        type: "section",
        title: "Key Exchange",
        subtitle: "Diffie–Hellman animated key exchange",
        targetView: "keyExchangeView",
        searchBlob: "key exchange diffie hellman public values shared secret generator prime modulus"
      },
      {
        type: "section",
        title: "Security Analysis",
        subtitle: "Security warnings, vulnerabilities, educational theory",
        targetView: "securityView",
        searchBlob: "security analysis vulnerabilities warning warnings issues advantages limitations educational theory"
      },
      {
        type: "section",
        title: "Comparison Matrix",
        subtitle: "Compare algorithms and security levels",
        targetView: "comparisonView",
        searchBlob: "comparison matrix compare table security levels recommended modern deprecated"
      },
      {
        type: "section",
        title: "Algorithm Workflow",
        subtitle: "Conceptual solving and computation steps",
        targetView: "playgroundView",
        searchBlob: "workflow computation steps solving logic substitution transposition block cipher public key"
      },
      {
        type: "section",
        title: "Formula Section",
        subtitle: "Encryption formula, decryption formula, variables",
        targetView: "playgroundView",
        searchBlob: "formula encryption decryption variables mathematical expression worked example mathjax"
      },
      {
        type: "section",
        title: "Glossary",
        subtitle: "Cryptographic terms and definitions",
        targetView: state.currentView,
        searchBlob: "glossary terms definitions cryptography vocabulary plaintext ciphertext modulus nonce key"
      }
    ];

    return [...algorithmEntries, ...sectionEntries];
  }

  function filterAlgorithmCards(query) {
    const q = query.trim().toLowerCase();

    algorithmCards.forEach(card => {
      const blob = [
        card.dataset.search || "",
        card.textContent || ""
      ].join(" ").toLowerCase();

      card.style.display = !q || blob.includes(q) ? "" : "none";
    });
  }

  function renderSearchResults(matches) {
    if (!searchResults) return;

    if (!matches.length) {
      searchResults.innerHTML = `
        <div class="search-result-item" style="cursor:default;">
          <div>
            <div class="search-result-title">No matching results</div>
            <div class="search-result-meta">Try searching by algorithm name, formula, attack type, or section.</div>
          </div>
        </div>
      `;
      openSearchResults();
      return;
    }

    searchResults.innerHTML = matches.map(match => `
      <button
        class="search-result-item"
        type="button"
        data-search-type="${escapeHTML(match.type)}"
        data-search-algo="${escapeHTML(match.algo || "")}"
        data-search-view="${escapeHTML(match.targetView || "")}"
      >
        <div>
          <div class="search-result-title">${escapeHTML(match.title)}</div>
          <div class="search-result-meta">${escapeHTML(match.subtitle)}</div>
        </div>
        <div class="search-result-meta">${escapeHTML(titleCase(match.type))}</div>
      </button>
    `).join("");

    openSearchResults();

    searchResults.querySelectorAll(".search-result-item[data-search-type]").forEach(btn => {
      btn.addEventListener("click", () => {
        const type = btn.dataset.searchType;
        const algo = btn.dataset.searchAlgo;
        const targetView = btn.dataset.searchView;

        if (type === "algorithm" && algo) {
          selectAlgorithm(algo, { switchToPlayground: true });
        } else if (targetView) {
          showView(targetView);
        }

        algorithmSearch.value = "";
        filterAlgorithmCards("");
        closeSearchResults();
      });
    });
  }

  function handleSearchInput() {
    const query = algorithmSearch?.value?.trim().toLowerCase() || "";
    filterAlgorithmCards(query);

    if (!query) {
      closeSearchResults();
      return;
    }

    const SEARCH_INDEX = buildSearchIndex();
    const matches = SEARCH_INDEX
      .filter(entry => entry.searchBlob.includes(query))
      .slice(0, 10);

    state.searchMatches = matches;
    renderSearchResults(matches);
  }

  /* =========================================================
     Algorithm Selection + Key Inputs
     ========================================================= */
  function setActiveAlgorithmCard(algo) {
    algorithmCards.forEach(card => {
      card.classList.toggle("active", card.dataset.algo === algo);
    });
  }

  function showKeySet(algo) {
    document.querySelectorAll(".key-set").forEach(set => {
      set.classList.toggle("active", set.dataset.algo === algo);
    });
  }

  function syncModeButtons() {
    modeButtons.forEach(btn => {
      btn.classList.toggle("active", btn.dataset.mode === state.currentMode);
    });

    if (currentModeLabel) {
      currentModeLabel.textContent = titleCase(state.currentMode);
    }
  }

  function collectKeys(algo) {
    switch (algo) {
      case "caesar":
        return { shift: document.getElementById("caesarShift")?.value || "3" };

      case "monoalphabetic":
        return { key: document.getElementById("monoKey")?.value || "" };

      case "affine":
        return {
          a: document.getElementById("affineA")?.value || "5",
          b: document.getElementById("affineB")?.value || "8"
        };

      case "playfair":
        return { keyword: document.getElementById("playfairKey")?.value || "" };

      case "vigenere":
        return { keyword: document.getElementById("vigenereKey")?.value || "" };

      case "hill":
        return { matrixKey: document.getElementById("hillKey")?.value || "" };

      case "railfence":
        return { rails: document.getElementById("railFenceRails")?.value || "3" };

      case "columnar":
        return { keyword: document.getElementById("columnarKey")?.value || "" };

      case "des":
        return { key: document.getElementById("desKey")?.value || "" };

      case "3des":
        return { key: document.getElementById("tripleDesKey")?.value || "" };

      case "aes":
        return { key: document.getElementById("aesKey")?.value || "" };

      case "rc4":
        return { key: document.getElementById("rc4Key")?.value || "" };

      case "rsa":
        return {
          publicKey: document.getElementById("rsaPublicKey")?.value || "",
          privateKey: document.getElementById("rsaPrivateKey")?.value || ""
        };

      case "elgamal":
        return {
          p: document.getElementById("elgamalP")?.value || "",
          g: document.getElementById("elgamalG")?.value || "",
          yField: document.getElementById("elgamalY")?.value || ""
        };

      case "ecc":
        return {
          params: document.getElementById("eccParams")?.value || ""
        };

      default:
        return {};
    }
  }

  function keySummaryFromObject(algo, keys) {
    switch (algo) {
      case "caesar":
        return `Shift = ${keys.shift}`;
      case "monoalphabetic":
        return `Substitution alphabet length = ${(keys.key || "").length}`;
      case "affine":
        return `a = ${keys.a}, b = ${keys.b}`;
      case "playfair":
      case "vigenere":
      case "columnar":
        return `Keyword = ${keys.keyword || "(not provided)"}`;
      case "hill":
        return `Matrix key = ${keys.matrixKey || "(not provided)"}`;
      case "railfence":
        return `Rails = ${keys.rails}`;
      case "des":
      case "3des":
      case "aes":
      case "rc4":
        return `Secret length = ${(keys.key || "").length}`;
      case "rsa":
        return `Public = ${keys.publicKey || "-"} | Private = ${keys.privateKey || "-"}`;
      case "elgamal":
        return `p=${keys.p || "-"}, g=${keys.g || "-"}, y/x=${keys.yField || "-"}`;
      case "ecc":
        return `Curve params provided = ${keys.params ? "Yes" : "No"}`;
      default:
        return "Key information unavailable";
    }
  }

  function updateQuickSummary(process = null) {
    const theory = getTheory(state.currentAlgorithm);
    const keys = collectKeys(state.currentAlgorithm);

    if (!quickSummaryList) return;

    if (!process) {
      quickSummaryList.innerHTML = `
        <li>Selected algorithm: ${escapeHTML(theory?.title || state.currentAlgorithm)}</li>
        <li>Mode: ${escapeHTML(titleCase(state.currentMode))}</li>
        <li>Implementation: ${escapeHTML(theory?.implementation || "Unknown")}</li>
        <li>${escapeHTML(keySummaryFromObject(state.currentAlgorithm, keys))}</li>
      `;
      return;
    }

    quickSummaryList.innerHTML = `
      <li>Selected algorithm: ${escapeHTML(theory?.title || state.currentAlgorithm)}</li>
      <li>Mode: ${escapeHTML(titleCase(state.currentMode))}</li>
      <li>Implementation: ${escapeHTML(theory?.implementation || "Unknown")}</li>
      <li>${escapeHTML(process.summary?.keySummary || keySummaryFromObject(state.currentAlgorithm, keys))}</li>
      <li>Output length: ${escapeHTML(String(process.result?.length || 0))} character(s)</li>
    `;
  }

  function updateOutputFormatHint(algo = state.currentAlgorithm, mode = state.currentMode) {
    const hint = OUTPUT_HINTS[algo]?.[mode] || "This algorithm has no special output-format guidance loaded yet.";
    if (outputFormatHint) {
      outputFormatHint.textContent = hint;
    }
  }

  function renderWorkflowPanel(algo = state.currentAlgorithm, process = null) {
    if (!algorithmWorkflowPanel) return;

    const theory = getTheory(algo);
    const steps = WORKFLOW_GUIDES[algo] || [
      { title: "Prepare the input", text: "Ensure the message and parameters match the selected algorithm." },
      { title: "Apply the transformation", text: "The algorithm processes the input according to its mathematical or procedural rules." },
      { title: "Interpret the result", text: "The output format depends on whether the algorithm uses text, bytes, integers, or structured ciphertext." }
    ];

    let processBlock = "";
    if (process && process.summary?.algorithm === algo) {
      processBlock = `
        <div class="result-card" style="margin-bottom:0;">
          <h4>Latest ${escapeHTML(titleCase(process.summary.mode || state.currentMode))} Result</h4>
          <p><strong>Key / Parameters:</strong> ${escapeHTML(process.summary?.keySummary || "Not available")}</p>
          <div class="code-output" style="margin-top:0.45rem;">${escapeHTML(process.result || "")}</div>
        </div>
      `;
    }

    algorithmWorkflowPanel.innerHTML = `
      ${steps.map((step, index) => `
        <div class="explanation-step">
          <div class="explanation-index">${index + 1}</div>
          <div class="explanation-content">
            <h4>${escapeHTML(step.title)}</h4>
            <p>${escapeHTML(step.text)}</p>
          </div>
        </div>
      `).join("")}
      ${processBlock}
      <div class="result-card" style="margin-bottom:0;">
        <h4>Algorithm Category Interpretation</h4>
        <p><strong>${escapeHTML(theory?.title || algo)}</strong> belongs to <strong>${escapeHTML(theory?.category || "Unknown Category")}</strong> and is classified as <strong>${escapeHTML(theory?.type || "Unknown Type")}</strong>.</p>
      </div>
    `;
  }

  function updateTheoryAndSecurity(algo) {
    const data = getTheory(algo);
    if (!data) return;

    // Snapshot
    if (selectedCategory) selectedCategory.textContent = data.category || "-";
    if (selectedType) selectedType.textContent = data.type || "-";
    if (difficultyLabel) difficultyLabel.textContent = data.difficultyLabel || "-";
    if (difficultyDescription) difficultyDescription.textContent = data.difficultyDescription || "";
    if (difficultyFill) difficultyFill.className = `difficulty-fill level-${data.difficultyLevel || 1}`;
    if (algorithmPreviewTitle) algorithmPreviewTitle.textContent = data.title || "";
    if (algorithmPreviewText) algorithmPreviewText.textContent = data.preview || "";

    // Formula
    if (encryptionFormula) encryptionFormula.textContent = data.encFormula || "";
    if (decryptionFormula) decryptionFormula.textContent = data.decFormula || "";

    if (formulaVariables) {
      formulaVariables.innerHTML = `
        <ul>
          ${(data.variables || []).map(item => `<li>${escapeHTML(item)}</li>`).join("")}
        </ul>
      `;
    }

    if (workedExample) {
      workedExample.innerHTML = (data.example || [])
        .map(line => `<p>${escapeHTML(line)}</p>`)
        .join("");
    }

    // Educational section
    if (theoryTitle) theoryTitle.textContent = data.title || "";
    if (theoryDefinition) theoryDefinition.textContent = data.definition || "";
    if (theoryType) theoryType.textContent = data.type || "";
    if (theoryCategory) theoryCategory.textContent = data.category || "";
    if (theoryHistory) theoryHistory.textContent = data.history || "";
    if (theoryEncryptionSteps) theoryEncryptionSteps.innerHTML = orderedListToHTML(data.encSteps || []);
    if (theoryDecryptionSteps) theoryDecryptionSteps.innerHTML = orderedListToHTML(data.decSteps || []);
    if (mathExplanation) mathExplanation.textContent = data.math || "";

    if (detailedExampleBox) {
      detailedExampleBox.innerHTML = `
        <div class="result-card" style="margin-bottom:0;">
          <h4>Detailed Example</h4>
          <div class="code-output">${(data.example || []).map(line => escapeHTML(line)).join("<br>")}</div>
        </div>
      `;
    }

    if (algorithmNotesBox) {
      algorithmNotesBox.innerHTML = `
        <div class="result-card" style="margin-bottom:0;">
          <h4>Implementation Note</h4>
          <p><strong>${escapeHTML(data.implementation || "Not specified")}</strong></p>
          <p style="margin-top:0.45rem;">${escapeHTML(data.notes || "")}</p>
        </div>
      `;
    }

    // Lists
    if (advantagesList) {
      advantagesList.innerHTML = (data.advantages || []).map(item => `<li>${escapeHTML(item)}</li>`).join("");
    }

    if (limitationsList) {
      limitationsList.innerHTML = (data.limitations || []).map(item => `<li>${escapeHTML(item)}</li>`).join("");
    }

    if (securityIssuesList) {
      securityIssuesList.innerHTML = (data.securityIssues || []).map(item => `<li>${escapeHTML(item)}</li>`).join("");
    }

    if (realWorldApplications) {
      realWorldApplications.textContent = data.applications || "";
    }

    // Security metadata
    if (securityKeySize) securityKeySize.textContent = data.securityInfo?.keySize || "-";
    if (securityBlockSize) securityBlockSize.textContent = data.securityInfo?.blockSize || "-";
    if (securityLevel) securityLevel.textContent = data.securityInfo?.level || "-";
    if (securityStatus) securityStatus.textContent = data.securityInfo?.status || "-";
    if (securityNote) securityNote.textContent = data.securityInfo?.note || "";

    if (securityWarningList) {
      securityWarningList.innerHTML = (data.securityInfo?.warningPills || [])
        .map(item => `<span class="warning-pill">${escapeHTML(item)}</span>`)
        .join("");
    }

    if (securityCompareNotes) {
      securityCompareNotes.innerHTML = `<p>${escapeHTML(data.securityInfo?.compareNotes || "")}</p>`;
    }

    updateOutputFormatHint(algo, state.currentMode);
    renderWorkflowPanel(algo, state.lastProcess);
  }

  function selectAlgorithm(algo, options = {}) {
    const data = getTheory(algo);
    if (!data) return;

    state.currentAlgorithm = algo;

    if (algorithmSelect) algorithmSelect.value = algo;
    setActiveAlgorithmCard(algo);
    showKeySet(algo);
    updateTheoryAndSecurity(algo);
    updateQuickSummary();

    if (options.switchToPlayground) {
      showView("playgroundView");
    }

    document.dispatchEvent(new CustomEvent("icl:algorithm-changed", {
      detail: { algorithm: algo }
    }));

    announce(`${data.title} selected`);
  }

  /* =========================================================
     Educational Mode
     ========================================================= */
  function applyEducationalMode() {
    state.educationalMode = !!educationalModeToggle?.checked;

    const formulaPanel = formulaGrid?.closest(".panel");
    if (formulaPanel) {
      formulaPanel.style.display = state.educationalMode ? "" : "none";
    }

    if (window.CryptoVisuals) {
      window.CryptoVisuals.setEducationalMode(state.educationalMode);
    }

    eduAccordions.forEach(acc => {
      if (!state.educationalMode) {
        acc.removeAttribute("open");
      } else {
        acc.setAttribute("open", "");
      }
    });
  }

  /* =========================================================
     Key Generation
     ========================================================= */
  function generateToyRSAKeypair() {
    const primePairs = [
      [61n, 53n],
      [47n, 59n],
      [71n, 67n],
      [73n, 79n]
    ];

    const pair = primePairs[Math.floor(Math.random() * primePairs.length)];
    const [p, q] = pair;
    const n = p * q;
    const phi = (p - 1n) * (q - 1n);

    const candidateEs = [17n, 5n, 3n, 257n];
    let e = 17n;
    let d = null;

    for (const cand of candidateEs) {
      if (window.CryptoAlgorithms.utils.modInverseBig(cand, phi) !== null) {
        e = cand;
        d = window.CryptoAlgorithms.utils.modInverseBig(e, phi);
        break;
      }
    }

    if (d === null) {
      throw new Error("Failed to generate toy RSA keypair.");
    }

    return {
      publicKey: `${e},${n}`,
      privateKey: `${d},${n}`
    };
  }

  function generateToyElGamalParams() {
    const primes = [467n, 563n, 587n, 719n];
    const p = primes[Math.floor(Math.random() * primes.length)];
    const g = 2n;
    const x = BigInt(2 + Math.floor(Math.random() * 40));
    const y = window.CryptoAlgorithms.utils.modPow(g, x, p);

    return {
      p: p.toString(),
      g: g.toString(),
      yField: `${y},${x}`
    };
  }

  function generateToyECCPreset() {
    const presets = [
      "p=97; a=2; b=3; G=3,6; Q=80,10; d=7; k=9",
      "p=97; a=2; b=3; G=3,6; Q=80,87; d=7; k=5",
      "p=97; a=2; b=3; G=3,6; Q=80,10; d=7; k=11"
    ];
    return presets[Math.floor(Math.random() * presets.length)];
  }

  function generateRandomAffine() {
    const validA = [1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, 25];
    return {
      a: validA[Math.floor(Math.random() * validA.length)],
      b: Math.floor(Math.random() * 26)
    };
  }

  function generateRandomHillMatrix() {
    const presets = [
      "3 3; 2 5",
      "11 8; 3 7",
      "7 8; 11 11",
      "6 24 1; 13 16 10; 20 17 15"
    ];
    return presets[Math.floor(Math.random() * presets.length)];
  }

  function generateKeysForCurrentAlgorithm() {
    const algo = state.currentAlgorithm;

    try {
      switch (algo) {
        case "caesar":
          document.getElementById("caesarShift").value = String(Math.floor(Math.random() * 26));
          break;

        case "monoalphabetic":
          document.getElementById("monoKey").value = shuffleString("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
          break;

        case "affine": {
          const { a, b } = generateRandomAffine();
          document.getElementById("affineA").value = String(a);
          document.getElementById("affineB").value = String(b);
          break;
        }

        case "playfair":
          document.getElementById("playfairKey").value = randomUppercaseWord(7);
          break;

        case "vigenere":
          document.getElementById("vigenereKey").value = randomUppercaseWord(6);
          break;

        case "hill":
          document.getElementById("hillKey").value = generateRandomHillMatrix();
          break;

        case "railfence":
          document.getElementById("railFenceRails").value = String(2 + Math.floor(Math.random() * 4));
          break;

        case "columnar":
          document.getElementById("columnarKey").value = randomUppercaseWord(5);
          break;

        case "des":
          document.getElementById("desKey").value = randomAlphaNum(8);
          break;

        case "3des":
          document.getElementById("tripleDesKey").value = randomAlphaNum(24);
          break;

        case "aes":
          document.getElementById("aesKey").value = randomAlphaNum(16);
          break;

        case "rc4":
          document.getElementById("rc4Key").value = randomAlphaNum(10);
          break;

        case "rsa": {
          const pair = generateToyRSAKeypair();
          document.getElementById("rsaPublicKey").value = pair.publicKey;
          document.getElementById("rsaPrivateKey").value = pair.privateKey;
          break;
        }

        case "elgamal": {
          const params = generateToyElGamalParams();
          document.getElementById("elgamalP").value = params.p;
          document.getElementById("elgamalG").value = params.g;
          document.getElementById("elgamalY").value = params.yField;
          break;
        }

        case "ecc":
          document.getElementById("eccParams").value = generateToyECCPreset();
          break;
      }

      updateQuickSummary();
      updateOutputFormatHint();
      renderWorkflowPanel(state.currentAlgorithm, state.lastProcess);

      setStatus("Generated parameters", "text-success");
      announce(`Generated parameters for ${state.currentAlgorithm}`);
    } catch (error) {
      console.error(error);
      setStatus("Generation failed", "text-danger");
    }
  }

  function useLastOutputAsInput() {
    const value = outputText?.value || "";
    if (!value) {
      setStatus("No output available", "text-warning");
      return;
    }

    if (inputText) inputText.value = value;

    // Convenient workflow: move to decrypt mode automatically
    state.currentMode = "decrypt";
    syncModeButtons();
    updateOutputFormatHint();
    updateQuickSummary();

    showView("playgroundView", { scroll: false });
    setStatus("Output copied to input", "text-success");
    announce("Output copied to input for decryption");
  }

  /* =========================================================
     Processing
     ========================================================= */
  async function processCurrent(mode) {
    const algo = state.currentAlgorithm;
    const input = inputText?.value ?? "";
    const keys = collectKeys(algo);

    state.currentMode = mode;
    syncModeButtons();
    updateOutputFormatHint(algo, mode);

    if (!input.trim()) {
      setStatus("Input required", "text-warning");
      const emptyProcess = showErrorCard(
        "No Input Provided",
        "Please enter plaintext or ciphertext before running the algorithm."
      );
      window.CryptoVisuals?.loadProcess(emptyProcess, { educationalMode: state.educationalMode });
      updateQuickSummary(emptyProcess);
      renderWorkflowPanel(algo, emptyProcess);
      return;
    }

    setButtonsBusy(true, mode);
    setStatus("Processing...");
    announce(`${titleCase(mode)} started`);

    try {
      const process = await window.CryptoAlgorithms.processAlgorithm(algo, mode, input, keys);

      state.lastProcess = process;
      outputText.value = process.result || "";
      setCharacterCount(process.result || "");
      setStatus(mode === "encrypt" ? "Encrypted" : "Decrypted", "text-success");
      updateQuickSummary(process);

      window.CryptoVisuals?.loadProcess(process, {
        educationalMode: state.educationalMode
      });

      renderWorkflowPanel(algo, process);
      updateOutputFormatHint(algo, mode);

      if (mode === "encrypt") {
        if (frequencyInput && !frequencyInput.value.trim()) {
          frequencyInput.value = process.result || "";
        }
        if (algo === "caesar" && bruteforceInput && !bruteforceInput.value.trim()) {
          bruteforceInput.value = process.result || "";
        }
      }

      document.dispatchEvent(new CustomEvent("icl:process-complete", {
        detail: { process, algorithm: algo, mode }
      }));

      announce(`${titleCase(mode)} completed successfully`);
    } catch (error) {
      outputText.value = "";
      setCharacterCount("");
      setStatus("Error", "text-danger");

      const errorProcess = showErrorCard(
        "Processing Error",
        error.message || "An unknown error occurred while processing the selected algorithm."
      );

      state.lastProcess = errorProcess;
      window.CryptoVisuals?.loadProcess(errorProcess, {
        educationalMode: state.educationalMode
      });
      updateQuickSummary(errorProcess);
      renderWorkflowPanel(algo, errorProcess);

      document.dispatchEvent(new CustomEvent("icl:process-error", {
        detail: { algorithm: algo, mode, error }
      }));

      announce("Processing error");
    } finally {
      setButtonsBusy(false);
    }
  }

  function clearWorkspace() {
    if (inputText) inputText.value = "";
    if (outputText) outputText.value = "";
    setCharacterCount("");
    setStatus("Waiting");
    state.lastProcess = null;
    updateQuickSummary();
    updateOutputFormatHint();
    renderWorkflowPanel(state.currentAlgorithm, null);
    window.CryptoVisuals?.clear();

    document.dispatchEvent(new CustomEvent("icl:workspace-cleared"));
    announce("Workspace cleared");
  }

  async function copyOutput() {
    const value = outputText?.value || "";
    if (!value) {
      setStatus("Nothing to copy", "text-warning");
      return;
    }

    try {
      await navigator.clipboard.writeText(value);
      setStatus("Copied", "text-success");
      announce("Output copied");
    } catch {
      outputText.select();
      document.execCommand("copy");
      setStatus("Copied", "text-success");
      announce("Output copied");
    }
  }

  /* =========================================================
     Frequency Analysis
     ========================================================= */
  function getLetterFrequency(text) {
    const counts = Array(26).fill(0);
    let total = 0;

    for (const ch of (text || "").toUpperCase()) {
      if (/[A-Z]/.test(ch)) {
        counts[ch.charCodeAt(0) - 65]++;
        total++;
      }
    }

    return { counts, total };
  }

  function drawFrequencyChart(text) {
    if (!frequencyCanvas) return;
    const ctx = frequencyCanvas.getContext("2d");
    if (!ctx) return;

    const { counts, total } = getLetterFrequency(text);
    const w = frequencyCanvas.width;
    const h = frequencyCanvas.height;

    const softText = getRootVar("--text-soft") || "#bfd0ee";
    const border = getRootVar("--border") || "rgba(180,225,255,0.12)";
    const accent = getRootVar("--accent") || "#00e5ff";
    const secondary = getRootVar("--secondary") || "#7a3cff";
    const surface = getRootVar("--surface-soft") || "rgba(255,255,255,0.04)";

    ctx.clearRect(0, 0, w, h);

    ctx.fillStyle = surface;
    ctx.fillRect(0, 0, w, h);

    const padLeft = 42;
    const padBottom = 32;
    const padTop = 20;
    const chartWidth = w - padLeft - 16;
    const chartHeight = h - padTop - padBottom;

    ctx.strokeStyle = border;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(padLeft, padTop);
    ctx.lineTo(padLeft, h - padBottom);
    ctx.lineTo(w - 12, h - padBottom);
    ctx.stroke();

    const maxCount = Math.max(...counts, 1);
    const stepX = chartWidth / 26;
    const barWidth = stepX - 8;

    counts.forEach((count, i) => {
      const x = padLeft + i * stepX + 4;
      const barHeight = (count / maxCount) * (chartHeight - 8);
      const y = h - padBottom - barHeight;

      const grad = ctx.createLinearGradient(0, y, 0, h - padBottom);
      grad.addColorStop(0, accent);
      grad.addColorStop(1, secondary);
      ctx.fillStyle = grad;
      ctx.fillRect(x, y, barWidth, barHeight);

      ctx.fillStyle = softText;
      ctx.font = "12px Inter";
      ctx.fillText(String.fromCharCode(65 + i), x + 2, h - 10);
    });

    const topLetters = counts
      .map((count, i) => ({ letter: String.fromCharCode(65 + i), count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 5);

    if (frequencySummary) {
      frequencySummary.innerHTML = `
        <div class="result-card">
          <h4>Frequency Summary</h4>
          <p>Total alphabetic letters analyzed: <strong>${total}</strong></p>
          <p>Most frequent letters: <strong>${topLetters.map(x => `${x.letter} (${x.count})`).join(", ")}</strong></p>
          <p style="margin-top:0.5rem;">Frequency analysis is especially useful against weak substitution ciphers that preserve statistical language patterns.</p>
        </div>
      `;
    }
  }

  /* =========================================================
     Brute Force Caesar
     ========================================================= */
  function bruteForceCaesar(ciphertext) {
    const results = [];
    for (let shift = 0; shift < 26; shift++) {
      const res = window.CryptoAlgorithms.caesarCipher(ciphertext, shift, "decrypt").result;
      results.push({ shift, text: res });
    }
    return results;
  }

  function runBruteForceDemo() {
    const text = bruteforceInput?.value?.trim() || outputText?.value?.trim() || "";
    if (!text) {
      bruteforceResults.innerHTML = `<p class="placeholder-text">Enter Caesar ciphertext to test all shifts.</p>`;
      return;
    }

    const results = bruteForceCaesar(text);
    bruteforceResults.innerHTML = results.map(item => `
      <div class="attack-card">
        <h4>Shift ${item.shift}</h4>
        <div class="code-output">${escapeHTML(item.text)}</div>
      </div>
    `).join("");
  }

  /* =========================================================
     Compare Algorithms
     ========================================================= */
  function getCompareDemoKeys(algo) {
    switch (algo) {
      case "caesar": return { shift: 3 };
      case "affine": return { a: 5, b: 8 };
      case "vigenere": return { keyword: "LEMON" };
      case "railfence": return { rails: 3 };
      case "columnar": return { keyword: "ZEBRA" };
      case "aes": return { key: "MyStrongAESKey123" };
      case "rsa": return { publicKey: "17,3233", privateKey: "2753,3233" };
      default: return {};
    }
  }

  async function runCompareMode() {
    const message = compareInput?.value?.trim() || "";
    if (!message) {
      compareResults.innerHTML = `<p class="placeholder-text">Enter a message to compare across algorithms.</p>`;
      return;
    }

    const selected = Array.from(document.querySelectorAll('.compare-options input[type="checkbox"]:checked'))
      .map(cb => cb.value);

    if (!selected.length) {
      compareResults.innerHTML = `<p class="placeholder-text">Select at least one algorithm.</p>`;
      return;
    }

    compareResults.innerHTML = `<p class="placeholder-text">Comparing algorithms...</p>`;

    const cards = [];
    for (const algo of selected) {
      try {
        const process = await window.CryptoAlgorithms.processAlgorithm(
          algo,
          "encrypt",
          message,
          getCompareDemoKeys(algo)
        );

        const info = getTheory(algo);
        cards.push(`
          <div class="compare-card">
            <h4>${escapeHTML(info?.title || algo)}</h4>
            <p><strong>Type:</strong> ${escapeHTML(info?.type || "Unknown")}</p>
            <p><strong>Security:</strong> ${escapeHTML(info?.securityInfo?.level || "Unknown")}</p>
            <p><strong>Demo Key:</strong> ${escapeHTML(process.summary?.keySummary || "Default demo key")}</p>
            <div class="code-output" style="margin-top:0.5rem;">${escapeHTML(process.result)}</div>
          </div>
        `);
      } catch (error) {
        cards.push(`
          <div class="compare-card">
            <h4>${escapeHTML(getTheory(algo)?.title || algo)}</h4>
            <div class="code-output text-danger">Error: ${escapeHTML(error.message)}</div>
          </div>
        `);
      }
    }

    compareResults.innerHTML = cards.join("");
  }

  /* =========================================================
     Attack Simulator
     ========================================================= */
  function runAttackSimulation() {
    const mode = attackMode?.value || "bruteforce-caesar";
    const source = outputText?.value?.trim() || inputText?.value?.trim() || "";
    const theory = getTheory(state.currentAlgorithm);

    if (!source && mode !== "known-plaintext" && mode !== "keyword-weakness") {
      attackResults.innerHTML = `
        <div class="attack-card">
          <h4>No Input Available</h4>
          <p>Enter or generate text before running this attack simulation.</p>
        </div>
      `;
      return;
    }

    if (mode === "bruteforce-caesar") {
      const attempts = bruteForceCaesar(source).slice(0, 12);
      attackResults.innerHTML = `
        <div class="attack-card">
          <h4>Brute Force Caesar</h4>
          <p>Caesar has only 25 meaningful shifts. An attacker can simply try every possibility and inspect which output looks readable.</p>
          <div class="code-output" style="margin-top:0.55rem;">
            ${attempts.map(item => `Shift ${item.shift}: ${escapeHTML(item.text)}`).join("<br>")}
          </div>
        </div>
      `;
      return;
    }

    if (mode === "frequency-analysis") {
      const { counts, total } = getLetterFrequency(source);
      const topLetters = counts
        .map((count, i) => ({ letter: String.fromCharCode(65 + i), count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 6);

      attackResults.innerHTML = `
        <div class="attack-card">
          <h4>Frequency Analysis</h4>
          <p>Statistical attacks compare observed ciphertext frequencies with expected language frequencies.</p>
          <p style="margin-top:0.4rem;">Total letters analyzed: <strong>${total}</strong></p>
          <p>Top letters found: <strong>${topLetters.map(t => `${t.letter} (${t.count})`).join(", ")}</strong></p>
          <p style="margin-top:0.5rem;">This is highly effective against Caesar and Monoalphabetic substitution, and can still assist attacks against other weak ciphers.</p>
        </div>
      `;
      return;
    }

    if (mode === "known-plaintext") {
      let explanation = "Known plaintext attacks exploit situations where some original text and matching ciphertext are both known.";

      switch (state.currentAlgorithm) {
        case "caesar":
          explanation = "One known plaintext-ciphertext pair can reveal the shift immediately.";
          break;
        case "affine":
          explanation = "Two plaintext-ciphertext pairs can often reveal the affine key values a and b.";
          break;
        case "hill":
          explanation = "Enough known plaintext blocks may reveal the key matrix through linear algebra.";
          break;
        case "monoalphabetic":
          explanation = "Known words and fixed language patterns help reconstruct the substitution alphabet.";
          break;
        default:
          explanation = "Many ciphers leak structure when attackers know some original text and can compare it to encrypted output.";
      }

      attackResults.innerHTML = `
        <div class="attack-card">
          <h4>Known Plaintext Demonstration</h4>
          <p><strong>Current algorithm:</strong> ${escapeHTML(theory?.title || state.currentAlgorithm)}</p>
          <p style="margin-top:0.5rem;">${escapeHTML(explanation)}</p>
        </div>
      `;
      return;
    }

    if (mode === "keyword-weakness") {
      let explanation = "Weak or predictable keywords reduce security and can make cryptanalysis easier.";

      switch (state.currentAlgorithm) {
        case "vigenere":
          explanation = "Short repeated keywords create periodic patterns. Kasiski examination and index of coincidence can reveal the key length.";
          break;
        case "columnar":
          explanation = "Short or guessable keywords can simplify reconstruction of column order and message structure.";
          break;
        case "playfair":
          explanation = "Weak keywords simplify recovery of the 5×5 matrix and reduce the effective complexity of the cipher.";
          break;
      }

      attackResults.innerHTML = `
        <div class="attack-card">
          <h4>Keyword Weakness Demonstration</h4>
          <p><strong>Current algorithm:</strong> ${escapeHTML(theory?.title || state.currentAlgorithm)}</p>
          <p style="margin-top:0.5rem;">${escapeHTML(explanation)}</p>
          <p style="margin-top:0.45rem;">Lesson: the quality of the key often matters as much as the algorithm itself.</p>
        </div>
      `;
    }
  }

  /* =========================================================
     Diffie–Hellman Animation + Generation
     ========================================================= */
  function clearDHTimer() {
    if (state.dhTimer) {
      clearInterval(state.dhTimer);
      state.dhTimer = null;
    }
  }

  function computeDHData() {
    return window.CryptoAlgorithms.diffieHellmanDemo(
      Number(dhPrime.value),
      Number(dhGenerator.value),
      Number(dhAlicePrivate.value),
      Number(dhBobPrivate.value)
    );
  }

  function resetDHView() {
    clearDHTimer();
    state.dhPhase = 0;

    if (dhAlicePrivateView) dhAlicePrivateView.textContent = `a = ${dhAlicePrivate.value}`;
    if (dhBobPrivateView) dhBobPrivateView.textContent = `b = ${dhBobPrivate.value}`;
    if (dhAlicePublicView) dhAlicePublicView.textContent = "A = ?";
    if (dhBobPublicView) dhBobPublicView.textContent = "B = ?";
    if (dhFormulaA) dhFormulaA.textContent = "A = g^a mod p";
    if (dhFormulaB) dhFormulaB.textContent = "B = g^b mod p";
    if (dhSharedSecret) dhSharedSecret.textContent = "Not computed";
    if (dhExchangeMessage) {
      dhExchangeMessage.textContent = "Public values will be exchanged here.";
      dhExchangeMessage.classList.remove("animate-left", "animate-right");
    }
  }

  function generateDHParams() {
    const presetPrimeGeneratorPairs = [
      { p: 23, g: 5 },
      { p: 29, g: 2 },
      { p: 31, g: 3 },
      { p: 47, g: 5 }
    ];

    const pair = presetPrimeGeneratorPairs[Math.floor(Math.random() * presetPrimeGeneratorPairs.length)];
    const a = 2 + Math.floor(Math.random() * 10);
    const b = 2 + Math.floor(Math.random() * 15);

    if (dhPrime) dhPrime.value = String(pair.p);
    if (dhGenerator) dhGenerator.value = String(pair.g);
    if (dhAlicePrivate) dhAlicePrivate.value = String(a);
    if (dhBobPrivate) dhBobPrivate.value = String(b);

    resetDHView();
    setStatus("DH parameters generated", "text-success");
    announce("Generated Diffie–Hellman parameters");
  }

  function applyDHPhase(phase) {
    let data;
    try {
      data = computeDHData();
    } catch {
      if (dhExchangeMessage) dhExchangeMessage.textContent = "Invalid Diffie–Hellman parameters.";
      return;
    }

    state.dhPhase = phase;

    if (dhAlicePrivateView) dhAlicePrivateView.textContent = `a = ${data.a}`;
    if (dhBobPrivateView) dhBobPrivateView.textContent = `b = ${data.b}`;
    if (dhFormulaA) dhFormulaA.textContent = `A = ${data.g}^${data.a} mod ${data.p}`;
    if (dhFormulaB) dhFormulaB.textContent = `B = ${data.g}^${data.b} mod ${data.p}`;

    if (dhExchangeMessage) {
      dhExchangeMessage.classList.remove("animate-left", "animate-right");
      void dhExchangeMessage.offsetWidth;
    }

    switch (phase) {
      case 0:
        resetDHView();
        break;

      case 1:
        if (dhAlicePublicView) dhAlicePublicView.textContent = `A = ${data.A}`;
        if (dhBobPublicView) dhBobPublicView.textContent = "B = ?";
        if (dhExchangeMessage) {
          dhExchangeMessage.textContent = `Alice computes A = ${data.A} and prepares to send it over the public channel.`;
          dhExchangeMessage.classList.add("animate-right");
        }
        if (dhSharedSecret) dhSharedSecret.textContent = "Not computed";
        break;

      case 2:
        if (dhAlicePublicView) dhAlicePublicView.textContent = `A = ${data.A}`;
        if (dhBobPublicView) dhBobPublicView.textContent = `B = ${data.B}`;
        if (dhExchangeMessage) {
          dhExchangeMessage.textContent = `Bob computes B = ${data.B} and prepares to send it.`;
          dhExchangeMessage.classList.add("animate-left");
        }
        if (dhSharedSecret) dhSharedSecret.textContent = "Not computed";
        break;

      case 3:
        if (dhAlicePublicView) dhAlicePublicView.textContent = `A = ${data.A}`;
        if (dhBobPublicView) dhBobPublicView.textContent = `B = ${data.B}`;
        if (dhExchangeMessage) {
          dhExchangeMessage.textContent = `A = ${data.A} and B = ${data.B} are exchanged openly. The private values remain secret.`;
          dhExchangeMessage.classList.add("animate-right");
        }
        if (dhSharedSecret) dhSharedSecret.textContent = "Computing...";
        break;

      case 4:
      default:
        if (dhAlicePublicView) dhAlicePublicView.textContent = `A = ${data.A}`;
        if (dhBobPublicView) dhBobPublicView.textContent = `B = ${data.B}`;
        if (dhExchangeMessage) {
          dhExchangeMessage.textContent = "Both Alice and Bob independently derive the same shared secret.";
          dhExchangeMessage.classList.add("animate-left");
        }
        if (dhSharedSecret) dhSharedSecret.textContent = `${data.sharedA} (Alice) = ${data.sharedB} (Bob)`;
        break;
    }
  }

  function getDHInterval() {
    const speed = dhSpeed?.value || "normal";
    if (speed === "slow") return 1800;
    if (speed === "fast") return 700;
    return 1100;
  }

  function startDHAnimation() {
    clearDHTimer();
    resetDHView();

    let phase = 0;
    state.dhTimer = setInterval(() => {
      phase += 1;
      applyDHPhase(phase);

      if (phase >= 4) {
        clearDHTimer();
      }
    }, getDHInterval());
  }

  function nextDHPhase() {
    clearDHTimer();
    const next = Math.min(state.dhPhase + 1, 4);
    applyDHPhase(next);
  }

  /* =========================================================
     Demo Values
     ========================================================= */
  function seedDemoValues() {
    const setIfEmpty = (id, value) => {
      const el = document.getElementById(id);
      if (el && !el.value) el.value = value;
    };

    setIfEmpty("monoKey", "QWERTYUIOPASDFGHJKLZXCVBNM");
    setIfEmpty("playfairKey", "MONARCHY");
    setIfEmpty("vigenereKey", "LEMON");
    setIfEmpty("hillKey", "3 3; 2 5");
    setIfEmpty("columnarKey", "ZEBRA");
    setIfEmpty("desKey", "DESKey12");
    setIfEmpty("tripleDesKey", "12345678ABCDEFGH87654321");
    setIfEmpty("aesKey", "MyStrongAESKey123");
    setIfEmpty("rc4Key", "streamkey");
    setIfEmpty("rsaPublicKey", "17,3233");
    setIfEmpty("rsaPrivateKey", "2753,3233");
    setIfEmpty("elgamalP", "467");
    setIfEmpty("elgamalG", "2");
    setIfEmpty("elgamalY", "32,5");
    setIfEmpty("eccParams", "p=97; a=2; b=3; G=3,6; Q=80,10; d=7; k=9");

    setIfEmpty("compareInput", "HELLO CRYPTO");
    setIfEmpty("frequencyInput", "THIS IS A SAMPLE TEXT FOR FREQUENCY ANALYSIS IN CRYPTOGRAPHY");
    setIfEmpty("bruteforceInput", "KHOOR");
  }

  /* =========================================================
     Self Tests
     ========================================================= */
  function runStartupTests() {
    try {
      if (!window.CryptoAlgorithms || typeof window.CryptoAlgorithms.runSelfTests !== "function") {
        console.error("CryptoAlgorithms is not loaded correctly. Check algorithms.js for syntax errors.");
        setStatus("Algorithm script failed to load", "text-danger");
        return;
      }

      const tests = window.CryptoAlgorithms.runSelfTests();
      console.table(tests);

      const failed = tests.filter(t => !t.pass);
      if (failed.length) {
        setStatus("Ready with warnings", "text-warning");
        console.warn("Some self-tests failed:", failed);
      } else {
        setStatus("Ready", "text-success");
      }
    } catch (error) {
      console.error("Self-test error:", error);
      setStatus("Ready with warnings", "text-warning");
    }
  }

  /* =========================================================
     Event Binding
     ========================================================= */
  function bindEvents() {
    themeToggle?.addEventListener("click", toggleTheme);

    sectionTabs.forEach(tab => {
      tab.addEventListener("click", () => {
        const target = tab.dataset.viewTarget;
        if (target) showView(target);
      });
    });

    featureNavCards.forEach(card => {
      card.addEventListener("click", () => {
        const target = card.dataset.jumpView;
        if (target) showView(target);
      });
    });

    algorithmCards.forEach(card => {
      card.addEventListener("click", () => {
        const algo = card.dataset.algo;
        if (algo) selectAlgorithm(algo, { switchToPlayground: true });
      });
    });

    algorithmSelect?.addEventListener("change", () => {
      selectAlgorithm(algorithmSelect.value);
    });

    modeButtons.forEach(btn => {
      btn.addEventListener("click", () => {
        state.currentMode = btn.dataset.mode;
        syncModeButtons();
        updateQuickSummary();
        updateOutputFormatHint();
        renderWorkflowPanel(state.currentAlgorithm, state.lastProcess);

        document.dispatchEvent(new CustomEvent("icl:mode-changed", {
          detail: { mode: state.currentMode }
        }));
      });
    });

    educationalModeToggle?.addEventListener("change", applyEducationalMode);

    encryptBtn?.addEventListener("click", () => processCurrent("encrypt"));
    decryptBtn?.addEventListener("click", () => processCurrent("decrypt"));
    clearBtn?.addEventListener("click", clearWorkspace);
    copyOutputBtn?.addEventListener("click", copyOutput);
    generateKeysBtn?.addEventListener("click", generateKeysForCurrentAlgorithm);
    useOutputAsInputBtn?.addEventListener("click", useLastOutputAsInput);

    algorithmSearch?.addEventListener("input", handleSearchInput);

    algorithmSearch?.addEventListener("keydown", e => {
      if (e.key === "Enter" && state.searchMatches.length) {
        e.preventDefault();
        const match = state.searchMatches[0];

        if (match.type === "algorithm") {
          selectAlgorithm(match.algo, { switchToPlayground: true });
        } else if (match.targetView) {
          showView(match.targetView);
        }

        algorithmSearch.value = "";
        filterAlgorithmCards("");
        closeSearchResults();
      }
    });

    clearSearchBtn?.addEventListener("click", () => {
      algorithmSearch.value = "";
      filterAlgorithmCards("");
      closeSearchResults();
    });

    document.addEventListener("click", e => {
      if (!searchResults?.contains(e.target) && !algorithmSearch?.contains(e.target)) {
        closeSearchResults();
      }
    });

    analyzeFrequencyBtn?.addEventListener("click", () => {
      drawFrequencyChart(frequencyInput.value);
      showView("attacksView", { scroll: false });
    });

    bruteforceBtn?.addEventListener("click", () => {
      runBruteForceDemo();
      showView("attacksView", { scroll: false });
    });

    compareBtn?.addEventListener("click", () => {
      runCompareMode();
      showView("comparisonView", { scroll: false });
    });

    runAttackBtn?.addEventListener("click", () => {
      runAttackSimulation();
      showView("attacksView", { scroll: false });
    });

    dhGenerateBtn?.addEventListener("click", generateDHParams);
    dhStartBtn?.addEventListener("click", startDHAnimation);
    dhNextBtn?.addEventListener("click", nextDHPhase);
    dhResetBtn?.addEventListener("click", resetDHView);

    inputText?.addEventListener("input", () => {
      if (!inputText.value.trim()) {
        setStatus("Waiting");
      }
    });
  }

  /* =========================================================
     Init
     ========================================================= */
  function init() {
    seedDemoValues();
    syncThemeToggleText();
    syncModeButtons();
    selectAlgorithm(state.currentAlgorithm, { switchToPlayground: false });
    updateQuickSummary();
    updateOutputFormatHint();
    renderWorkflowPanel(state.currentAlgorithm, null);
    applyEducationalMode();
    showView("overviewView", { scroll: false });
    drawFrequencyChart(frequencyInput?.value || "");
    resetDHView();
    bindEvents();
    runStartupTests();

    window.CryptoVisuals?.clear();

    document.dispatchEvent(new CustomEvent("icl:app-ready"));
  }

  init();
})();