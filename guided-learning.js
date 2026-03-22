/* =========================================================
   Interactive Cryptography Lab
   Updated guided-learning.js

   Adds:
   - Guided Beginner Walkthrough Mode
   - Teaching overlays for selected algorithms
   - Glossary modal with search
   - Key Exchange / Diffie–Hellman walkthrough support
   ========================================================= */

(() => {
  "use strict";

  const algorithmSelect = document.getElementById("algorithmSelect");
  const algorithmCards = Array.from(document.querySelectorAll(".algo-card"));
  const modeButtons = Array.from(document.querySelectorAll(".mode-btn"));

  const walkthroughToggle = document.getElementById("walkthroughModeToggle");
  const walkthroughSection = document.getElementById("walkthroughSection");
  const walkthroughContent = document.getElementById("walkthroughContent");
  const walkthroughProgress = document.getElementById("walkthroughProgress");
  const walkthroughFocus = document.getElementById("walkthroughFocus");
  const walkthroughPrevBtn = document.getElementById("walkthroughPrevBtn");
  const walkthroughNextBtn = document.getElementById("walkthroughNextBtn");
  const walkthroughResetBtn = document.getElementById("walkthroughResetBtn");

  const teachingOverlayPanel = document.getElementById("teachingOverlayPanel");

  const openGlossaryBtn = document.getElementById("openGlossaryBtn");
  const closeGlossaryBtn = document.getElementById("closeGlossaryBtn");
  const glossaryModal = document.getElementById("glossaryModal");
  const glossaryBackdrop = document.getElementById("glossaryBackdrop");
  const glossarySearch = document.getElementById("glossarySearch");
  const glossaryList = document.getElementById("glossaryList");

  const dhPrime = document.getElementById("dhPrime");
  const dhGenerator = document.getElementById("dhGenerator");
  const dhAlicePrivate = document.getElementById("dhAlicePrivate");
  const dhBobPrivate = document.getElementById("dhBobPrivate");
  const dhGenerateBtn = document.getElementById("dhGenerateBtn");
  const dhStartBtn = document.getElementById("dhStartBtn");
  const dhNextBtn = document.getElementById("dhNextBtn");
  const dhResetBtn = document.getElementById("dhResetBtn");

  const state = {
    walkthroughEnabled: true,
    walkthroughStep: 0,
    latestProcess: null,
    latestAlgorithm: null,
    currentGuideMode: "algorithm"
  };

  const GLOSSARY = [
    { term: "Plaintext", category: "Basics", definition: "The original readable message before encryption." },
    { term: "Ciphertext", category: "Basics", definition: "The encrypted form of a message after applying a cipher." },
    { term: "Key", category: "Basics", definition: "A value or parameter that controls encryption and decryption." },
    { term: "Substitution Cipher", category: "Classical", definition: "A cipher that replaces symbols with other symbols according to a rule." },
    { term: "Transposition Cipher", category: "Classical", definition: "A cipher that rearranges symbol positions without changing the symbols themselves." },
    { term: "Polyalphabetic Cipher", category: "Classical", definition: "A substitution cipher that changes the mapping across positions, such as Vigenère." },
    { term: "Digraph", category: "Classical", definition: "A pair of letters processed together, as in the Playfair cipher." },
    { term: "Modular Arithmetic", category: "Mathematics", definition: "Arithmetic where values wrap around after reaching a fixed modulus, such as mod 26." },
    { term: "Modular Inverse", category: "Mathematics", definition: "A value a⁻¹ such that a·a⁻¹ ≡ 1 mod n." },
    { term: "Determinant", category: "Mathematics", definition: "A matrix value used in Hill cipher to determine whether a matrix is invertible." },
    { term: "Matrix Inverse", category: "Mathematics", definition: "A matrix that reverses the action of the original matrix, when one exists." },
    { term: "Prime Number", category: "Number Theory", definition: "An integer greater than 1 with no positive divisors other than 1 and itself." },
    { term: "Generator", category: "Number Theory", definition: "A base value used to generate elements of a multiplicative group modulo p." },
    { term: "Finite Field", category: "Number Theory", definition: "A mathematical structure with a finite number of elements supporting arithmetic operations." },
    { term: "Block Cipher", category: "Modern Crypto", definition: "A cipher that encrypts data in fixed-size blocks, such as AES and DES." },
    { term: "Stream Cipher", category: "Modern Crypto", definition: "A cipher that encrypts data byte-by-byte using a generated keystream." },
    { term: "Initialization Vector (IV)", category: "Modern Crypto", definition: "A non-secret random value used to vary encryption output between runs." },
    { term: "Nonce", category: "Modern Crypto", definition: "A number used once, often required for safe authenticated encryption." },
    { term: "Feistel Network", category: "Modern Crypto", definition: "A block cipher structure where encryption and decryption use related round operations." },
    { term: "Public Key", category: "Asymmetric", definition: "A key that may be shared openly and used for encryption or signature verification." },
    { term: "Private Key", category: "Asymmetric", definition: "A secret key used for decryption or digital signing." },
    { term: "RSA", category: "Asymmetric", definition: "A public-key cryptosystem based on modular exponentiation and the hardness of factoring." },
    { term: "ElGamal", category: "Asymmetric", definition: "A public-key cryptosystem based on discrete logarithms and ephemeral randomness." },
    { term: "ECC", category: "Asymmetric", definition: "Elliptic Curve Cryptography, a public-key system based on point multiplication." },
    { term: "Diffie–Hellman", category: "Key Exchange", definition: "A method allowing two parties to derive a shared secret over a public channel." },
    { term: "Brute Force Attack", category: "Attacks", definition: "Trying every possible key until the correct one is found." },
    { term: "Frequency Analysis", category: "Attacks", definition: "A statistical attack based on how often letters or symbols appear in natural language." },
    { term: "Known Plaintext Attack", category: "Attacks", definition: "An attack where the adversary knows some original plaintext and matching ciphertext." },
    { term: "Digital Signature", category: "Applications", definition: "A cryptographic method that proves authenticity and integrity using a private key." },
    { term: "Key Exchange", category: "Applications", definition: "A process by which communicating parties establish a shared secret or session key." }
  ];

  const WALKTHROUGHS = {
    caesar: [
      {
        title: "Choose a simple alphabetic message",
        text: "Start with a word or phrase containing letters, such as HELLO. Caesar shifts letters, so alphabetic input makes the transformation easiest to understand.",
        tags: ["Letters recommended", "Shift-based cipher", "Good beginner example"]
      },
      {
        title: "Set the shift value",
        text: "The shift tells the cipher how many positions each letter moves through the alphabet. A shift of 3 means A becomes D, B becomes E, and so on.",
        tags: ["Use 0–25", "Integer key", "Fixed shift"]
      },
      {
        title: "Run encryption and inspect the mapping",
        text: "After encryption, compare each input letter with its output. You should see the same shift applied repeatedly.",
        tags: ["Letter mapping", "Mod 26", "Step-by-step"]
      },
      {
        title: "Understand the weakness",
        text: "Caesar is extremely weak because only a small number of shifts are possible. It is easy to brute force.",
        tags: ["Very weak", "Brute-force trivial", "Educational only"]
      }
    ],

    monoalphabetic: [
      {
        title: "Use letter-based input",
        text: "Monoalphabetic substitution is easiest to understand with alphabetic plaintext.",
        tags: ["Alphabetic text", "Fixed substitution", "Permutation"]
      },
      {
        title: "Provide a 26-letter key",
        text: "The substitution alphabet must contain every letter exactly once.",
        tags: ["26 unique letters", "No duplicates", "Inverse needed"]
      },
      {
        title: "Observe repeated substitutions",
        text: "Every occurrence of the same plaintext letter always becomes the same ciphertext letter.",
        tags: ["Repeated mapping", "Pattern leakage", "Frequency weakness"]
      }
    ],

    affine: [
      {
        title: "Map letters to numbers",
        text: "Affine treats each letter as a number between 0 and 25.",
        tags: ["Letter indexing", "Modular arithmetic", "Math-based"]
      },
      {
        title: "Choose valid a and b",
        text: "Parameter a must be invertible modulo 26; parameter b is the additive offset.",
        tags: ["gcd(a,26)=1", "Integer keys", "Inverse required"]
      },
      {
        title: "Apply the linear transformation",
        text: "Encryption uses ax + b mod 26. Decryption uses the modular inverse of a.",
        tags: ["Linear formula", "Inverse", "Weak but educational"]
      }
    ],

    playfair: [
      {
        title: "Prepare digraphs",
        text: "Playfair works on pairs of letters, not single letters.",
        tags: ["Digraphs", "Pair-based", "Filler letters"]
      },
      {
        title: "Build the keyword matrix",
        text: "The keyword creates the 5×5 matrix used to transform pairs.",
        tags: ["5×5 matrix", "Keyword", "I/J merge"]
      },
      {
        title: "Apply row, column, or rectangle rules",
        text: "Each digraph follows one of three geometric transformation rules.",
        tags: ["Same row", "Same column", "Rectangle rule"]
      }
    ],

    vigenere: [
      {
        title: "Use a keyword",
        text: "Vigenère repeats a keyword across the message so each position gets its own shift.",
        tags: ["Keyword", "Polyalphabetic", "Repeated key"]
      },
      {
        title: "Align keyword to plaintext",
        text: "Write the keyword under the plaintext and repeat it as needed.",
        tags: ["Position-wise shifting", "Key stream idea", "Different shifts"]
      },
      {
        title: "Understand the weakness",
        text: "Repeated-key structure can be detected by classical attacks such as Kasiski examination.",
        tags: ["Repeated-key weakness", "Kasiski", "Historic"]
      }
    ],

    hill: [
      {
        title: "Prepare blocks and vectors",
        text: "Hill cipher groups letters into blocks matching the matrix dimension.",
        tags: ["Blocks", "Vectors", "Alphabetic normalization"]
      },
      {
        title: "Use an invertible matrix",
        text: "The matrix key must have an inverse modulo 26.",
        tags: ["Matrix inverse", "Determinant", "Mod 26"]
      },
      {
        title: "Multiply and reduce",
        text: "Each vector is multiplied by the matrix and reduced modulo 26 before converting back to letters.",
        tags: ["Linear algebra", "Modular reduction", "Educational math"]
      }
    ],

    railfence: [
      {
        title: "Write text in zigzag form",
        text: "Rail Fence changes character positions by writing diagonally across rails.",
        tags: ["Transposition", "Zigzag", "Visual cipher"]
      },
      {
        title: "Read each rail",
        text: "The ciphertext is obtained by reading the rail rows in order.",
        tags: ["Rail order", "Position-based", "Weak"]
      }
    ],

    columnar: [
      {
        title: "Write text into a keyword grid",
        text: "Columnar transposition arranges the message into rows beneath the keyword.",
        tags: ["Grid", "Keyword", "Column order"]
      },
      {
        title: "Sort columns by keyword order",
        text: "Columns are read according to the alphabetical order of the keyword letters.",
        tags: ["Permutation", "Column sorting", "Transposition"]
      }
    ],

    des: [
      {
        title: "Understand the educational block model",
        text: "This DES implementation is an educational Feistel-style demonstration rather than a production-standard bit-level DES library.",
        tags: ["Educational demo", "Feistel", "Legacy cipher"]
      },
      {
        title: "Process in rounds",
        text: "Blocks are split and transformed across multiple rounds using derived key material.",
        tags: ["Rounds", "Left/right halves", "Internal structure"]
      }
    ],

    "3des": [
      {
        title: "Understand triple-stage processing",
        text: "3DES applies DES-style processing three times to improve on single DES historically.",
        tags: ["Triple stages", "Legacy", "Historical extension"]
      },
      {
        title: "Reverse all stages to decrypt",
        text: "Decryption works by reversing the educational triple-stage flow.",
        tags: ["Stage reversal", "Block cipher", "Legacy learning"]
      }
    ],

    aes: [
      {
        title: "Use any text and a secret",
        text: "AES in this lab uses browser-side Web Crypto, so ordinary text and a non-empty secret are enough to begin.",
        tags: ["Modern encryption", "Browser crypto", "Practical"]
      },
      {
        title: "Understand IV usage",
        text: "A random IV is generated so encrypting the same message twice does not produce the same output.",
        tags: ["IV", "Randomness", "Safer mode"]
      },
      {
        title: "Learn the real-world lesson",
        text: "AES can be strong, but only when keys, IVs, and modes are handled correctly.",
        tags: ["Modern standard", "Strong when used correctly", "Operational security"]
      }
    ],

    rc4: [
      {
        title: "Understand the keystream idea",
        text: "RC4 produces a pseudorandom keystream and XORs it with plaintext bytes.",
        tags: ["Keystream", "XOR", "Stream cipher"]
      },
      {
        title: "Understand the warning",
        text: "RC4 is deprecated because its keystream has known statistical weaknesses.",
        tags: ["Deprecated", "Biased keystream", "Educational only"]
      }
    ],

    rsa: [
      {
        title: "Use public and private keys",
        text: "RSA encrypts with the public key and decrypts with the private key.",
        tags: ["Asymmetric", "Public key", "Private key"]
      },
      {
        title: "Convert messages into numbers",
        text: "In this educational demo, plaintext bytes are treated as small integers.",
        tags: ["Modular exponentiation", "Toy values", "Byte-based demo"]
      },
      {
        title: "Understand the real-world warning",
        text: "Real RSA requires large keys and secure padding. Toy values are useful only for learning.",
        tags: ["Educational demo", "Padding matters", "Not toy-secure"]
      }
    ],

    elgamal: [
      {
        title: "Understand randomness",
        text: "ElGamal uses a fresh random ephemeral value during encryption.",
        tags: ["Random k", "Probabilistic encryption", "Discrete logs"]
      },
      {
        title: "Observe c1 and c2",
        text: "The ciphertext contains a public component c1 and a masked data component c2.",
        tags: ["c1", "c2", "Field masking"]
      },
      {
        title: "Know the key warning",
        text: "Reusing the same random k can completely destroy ElGamal security.",
        tags: ["Fresh randomness required", "Parameter sensitive", "Educational demo"]
      }
    ],

    ecc: [
      {
        title: "Understand point-based cryptography",
        text: "ECC uses points on elliptic curves rather than integer factorization.",
        tags: ["Point multiplication", "Modern public key", "Elliptic curves"]
      },
      {
        title: "Observe shared-point derivation",
        text: "The demo shows how an ephemeral point and a public point combine to derive shared information.",
        tags: ["Shared point", "Hybrid demo", "Asymmetric math"]
      },
      {
        title: "Understand modern relevance",
        text: "ECC is widely used because it offers strong security with smaller keys than many older methods.",
        tags: ["Modern", "Efficient", "Standard curves matter"]
      }
    ]
  };

  const KEY_EXCHANGE_WALKTHROUGH = [
    {
      title: "Choose public parameters p and g",
      text: "Both parties agree on a prime modulus p and a generator g. These values can be shared publicly.",
      tags: ["Prime modulus", "Generator", "Public parameters"]
    },
    {
      title: "Choose private values",
      text: "Alice picks a secret a and Bob picks a secret b. These values must remain private.",
      tags: ["Private a", "Private b", "Secret values"]
    },
    {
      title: "Compute public values",
      text: "Alice computes A = g^a mod p and Bob computes B = g^b mod p.",
      tags: ["Public A", "Public B", "Modular exponentiation"]
    },
    {
      title: "Exchange public values",
      text: "Alice and Bob exchange A and B over the public channel. The private values are never transmitted.",
      tags: ["Public exchange", "Safe channel use", "Private values hidden"]
    },
    {
      title: "Derive the shared secret",
      text: "Alice computes B^a mod p and Bob computes A^b mod p. Both obtain the same shared secret.",
      tags: ["Shared secret", "Same result", "Key exchange success"]
    }
  ];

  const GENERIC_WALKTHROUGH = [
    {
      title: "Check the required input format",
      text: "Use the Input Guidance panel to confirm whether the selected algorithm expects alphabetic text, numeric parameters, matrices, primes, or key pairs.",
      tags: ["Read guidance", "Use valid format", "Avoid input errors"]
    },
    {
      title: "Load the example if needed",
      text: "Use the Try Example button to populate all required fields with a valid demonstration input for the selected algorithm.",
      tags: ["Try Example", "Beginner friendly", "Fast start"]
    },
    {
      title: "Run the algorithm and inspect the steps",
      text: "Use Encrypt or Decrypt and then examine the visualization and explanation panels.",
      tags: ["Interactive output", "Visualization", "Learning by inspection"]
    },
    {
      title: "Study the security meaning",
      text: "Check the Security Strength Indicator and warning panel to understand whether the selected algorithm is educational, historic, deprecated, or modern.",
      tags: ["Practical relevance", "Security level", "Modern vs historic"]
    }
  ];

  function escapeHTML(str = "") {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function getCurrentAlgorithm() {
    return algorithmSelect?.value || document.querySelector(".algo-card.active")?.dataset.algo || "caesar";
  }

  function getCurrentMode() {
    return document.querySelector(".mode-btn.active")?.dataset.mode || "encrypt";
  }

  function getWalkthroughSteps() {
    const currentView = document.querySelector(".app-view.active")?.id || "overviewView";

    if (currentView === "keyExchangeView") {
      state.currentGuideMode = "keyexchange";
      return KEY_EXCHANGE_WALKTHROUGH;
    }

    state.currentGuideMode = "algorithm";
    const algo = getCurrentAlgorithm();
    return WALKTHROUGHS[algo] || GENERIC_WALKTHROUGH;
  }

  function renderWalkthrough() {
    if (!walkthroughSection || !walkthroughContent) return;

    state.walkthroughEnabled = !!walkthroughToggle?.checked;
    walkthroughSection.style.display = state.walkthroughEnabled ? "" : "none";
    if (!state.walkthroughEnabled) return;

    const steps = getWalkthroughSteps();

    if (!steps.length) {
      walkthroughContent.innerHTML = `
        <div class="placeholder-explanation">
          No beginner walkthrough is available right now.
        </div>
      `;
      return;
    }

    if (state.walkthroughStep >= steps.length) state.walkthroughStep = steps.length - 1;
    if (state.walkthroughStep < 0) state.walkthroughStep = 0;

    const current = steps[state.walkthroughStep];
    const algo = getCurrentAlgorithm();
    const info = window.THEORY_DATA?.[algo];

    if (walkthroughProgress) {
      walkthroughProgress.textContent = `${state.walkthroughStep + 1} / ${steps.length}`;
    }

    if (walkthroughFocus) {
      walkthroughFocus.textContent = current.title;
    }

    let headerText = "Guided Learning";
    if (state.currentGuideMode === "keyexchange") {
      headerText = "Diffie–Hellman Key Exchange";
    } else {
      headerText = info?.title || algo;
    }

    let dynamicBlock = "";
    if (state.latestProcess && state.currentGuideMode === "algorithm" && state.latestProcess.summary?.algorithm === algo) {
      dynamicBlock = `
        <div class="result-card" style="margin-top:0.7rem; margin-bottom:0;">
          <h4>Latest ${escapeHTML(getCurrentMode())} Result</h4>
          <p><strong>Key:</strong> ${escapeHTML(state.latestProcess.summary?.keySummary || "No key summary")}</p>
          <div class="code-output" style="margin-top:0.45rem;">${escapeHTML(state.latestProcess.result || "")}</div>
        </div>
      `;
    }

    walkthroughContent.innerHTML = `
      <div class="walkthrough-step-card">
        <div class="walkthrough-step-index">${state.walkthroughStep + 1}</div>
        <div class="walkthrough-step-content">
          <h4>${escapeHTML(headerText)} — ${escapeHTML(current.title)}</h4>
          <p>${escapeHTML(current.text)}</p>
          <div class="walkthrough-tag-row">
            ${(current.tags || []).map(tag => `<span class="walkthrough-tag">${escapeHTML(tag)}</span>`).join("")}
          </div>
          ${dynamicBlock}
        </div>
      </div>
    `;
  }

  function renderGenericModernOverlay(process) {
    const steps = process?.steps || [];

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Conceptual Processing Overlay</div>
      <div class="overlay-caption">This algorithm is best understood through processing stages rather than manual letter-by-letter substitution.</div>

      <div class="overlay-pipeline">
        ${steps.slice(0, 4).map((step, index) => `
          <div class="overlay-stage-box ${index === 0 ? "active" : ""}">
            ${escapeHTML(step.title)}
          </div>
        `).join('<div class="overlay-arrow">→</div>')}
      </div>

      ${
        steps.length
          ? `<div class="overlay-caption" style="margin-top:1rem;">Highlighted stage: ${escapeHTML(steps[0].title)}</div>`
          : `<div class="overlay-caption" style="margin-top:1rem;">Run the algorithm to see the conceptual processing stages.</div>`
      }
    `;
  }

  function renderCaesarOverlay(process) {
    const shift = Number(document.getElementById("caesarShift")?.value || 3);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".split("");
    const shifted = alphabet.map((_, i) => alphabet[(i + shift) % 26]);

    const rows = process?.visualization?.rows || [];
    const row1 = rows[0]?.values || [];
    const row3 = rows[2]?.values || [];

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Animated Alphabet Shift Overlay</div>
      <div class="overlay-caption">Caesar works by shifting each letter through the alphabet by a fixed amount.</div>

      <div class="overlay-alphabet-strip">
        <div class="overlay-strip-row">
          <div class="overlay-strip-label">Alphabet</div>
          <div class="overlay-chip-row">
            ${alphabet.slice(0, 13).map(ch => `<span class="overlay-chip">${ch}</span>`).join("")}
          </div>
        </div>

        <div class="overlay-strip-row">
          <div class="overlay-strip-label">Shifted (+${shift})</div>
          <div class="overlay-chip-row">
            ${shifted.slice(0, 13).map(ch => `<span class="overlay-chip accent">${ch}</span>`).join("")}
          </div>
        </div>
      </div>

      ${
        row1.length
          ? `
            <div class="overlay-caption" style="margin-top:1rem;">Current input-to-output mapping:</div>
            <div class="overlay-chip-row">
              ${row1.map((ch, i) => `
                <span class="overlay-chip">${escapeHTML(ch)}</span>
                <span class="overlay-arrow">→</span>
                <span class="overlay-chip result">${escapeHTML(row3[i] || "")}</span>
              `).join("")}
            </div>
          `
          : `<div class="overlay-caption" style="margin-top:1rem;">Run Encrypt or press Try Example to animate the letter mapping.</div>`
      }
    `;
  }

  function renderVigenereOverlay(process) {
    const rows = process?.visualization?.rows || [];
    const plain = rows[0]?.values || [];
    const key = rows[1]?.values || [];
    const result = rows[3]?.values || [];

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Keyword Alignment Overlay</div>
      <div class="overlay-caption">Vigenère applies a different shift at each position based on the keyword.</div>

      ${
        plain.length
          ? `
            <table class="overlay-grid-table">
              <tbody>
                <tr>
                  <th>Input</th>
                  ${plain.map(v => `<td>${escapeHTML(v)}</td>`).join("")}
                </tr>
                <tr>
                  <th>Keyword</th>
                  ${key.map(v => `<td>${escapeHTML(v)}</td>`).join("")}
                </tr>
                <tr>
                  <th>Output</th>
                  ${result.map(v => `<td>${escapeHTML(v)}</td>`).join("")}
                </tr>
              </tbody>
            </table>
          `
          : `<div class="overlay-caption">Use Try Example or run the cipher to see the keyword repeated under the plaintext.</div>`
      }
    `;
  }

  function renderPlayfairOverlay(process) {
    const vis = process?.visualization;
    const matrix = vis?.matrix || [];
    const digraphs = vis?.digraphs || [];

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Playfair Matrix Overlay</div>
      <div class="overlay-caption">Playfair encrypts pairs of letters using row, column, or rectangle rules.</div>

      ${
        matrix.length
          ? `
            <div class="overlay-matrix-grid">
              ${matrix.map(row => `
                <div class="overlay-matrix-row">
                  ${row.map(cell => `<div class="overlay-matrix-cell">${escapeHTML(cell)}</div>`).join("")}
                </div>
              `).join("")}
            </div>

            <div class="overlay-caption" style="margin-top:1rem;">Sample digraph transformations:</div>
            <div class="overlay-chip-row">
              ${digraphs.slice(0, 4).map(d => `
                <span class="overlay-chip">${escapeHTML(d.input)}</span>
                <span class="overlay-arrow">→</span>
                <span class="overlay-chip result">${escapeHTML(d.output)}</span>
                <span class="overlay-chip key">${escapeHTML(d.rule)}</span>
              `).join("")}
            </div>
          `
          : `<div class="overlay-caption">Run the cipher to display the generated 5×5 matrix and digraph rules.</div>`
      }
    `;
  }

  function renderHillOverlay(process) {
    const vis = process?.visualization;
    const matrix = vis?.matrix || [];
    const blocks = vis?.blocks || [];

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Matrix Transformation Overlay</div>
      <div class="overlay-caption">Hill converts blocks of letters into vectors and multiplies them by the key matrix.</div>

      ${
        matrix.length
          ? `
            <div class="overlay-matrix-grid">
              ${matrix.map(row => `
                <div class="overlay-matrix-row">
                  ${row.map(cell => `<div class="overlay-matrix-cell highlight">${escapeHTML(String(cell))}</div>`).join("")}
                </div>
              `).join("")}
            </div>

            ${
              blocks.length
                ? `
                  <div class="overlay-caption" style="margin-top:1rem;">First block transformation:</div>
                  <div class="overlay-pipeline">
                    <div class="overlay-stage-box active">${escapeHTML(blocks[0].input)}</div>
                    <div class="overlay-arrow">→</div>
                    <div class="overlay-stage-box">[${escapeHTML(blocks[0].vector.join(", "))}]</div>
                    <div class="overlay-arrow">→</div>
                    <div class="overlay-stage-box">[${escapeHTML(blocks[0].outputVector.join(", "))}]</div>
                    <div class="overlay-arrow">→</div>
                    <div class="overlay-stage-box active">${escapeHTML(blocks[0].output)}</div>
                  </div>
                `
                : ""
            }
          `
          : `<div class="overlay-caption">Run the Hill cipher to see matrix multiplication on plaintext blocks.</div>`
      }
    `;
  }

  function renderRailFenceOverlay(process) {
    const rows = process?.visualization?.rows || [];

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Rail Zigzag Overlay</div>
      <div class="overlay-caption">Rail Fence rearranges character positions by writing the message diagonally across rails.</div>

      ${
        rows.length
          ? `
            <div class="overlay-rail-stack">
              ${rows.map((row, i) => `<div class="overlay-rail-line"><strong>Rail ${i + 1}:</strong> ${escapeHTML(row)}</div>`).join("")}
            </div>
          `
          : `<div class="overlay-caption">Run the cipher to display the zigzag writing pattern.</div>`
      }
    `;
  }

  function renderColumnarOverlay(process) {
    const vis = process?.visualization;
    const keyword = vis?.keyword || "";
    const grid = vis?.grid || [];

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Column Order Overlay</div>
      <div class="overlay-caption">Columnar transposition writes text under a keyword and reads columns in sorted keyword order.</div>

      ${
        keyword && grid.length
          ? `
            <table class="overlay-grid-table">
              <thead>
                <tr>${keyword.split("").map(ch => `<th>${escapeHTML(ch)}</th>`).join("")}</tr>
              </thead>
              <tbody>
                ${grid.map(row => `<tr>${row.map(ch => `<td>${escapeHTML(ch)}</td>`).join("")}</tr>`).join("")}
              </tbody>
            </table>
          `
          : `<div class="overlay-caption">Run the cipher to display the keyword grid and transposition order.</div>`
      }
    `;
  }

  function renderDiffieHellmanOverlay() {
    const p = dhPrime?.value || "23";
    const g = dhGenerator?.value || "5";
    const a = dhAlicePrivate?.value || "6";
    const b = dhBobPrivate?.value || "15";

    let formulaA = `A = ${g}^${a} mod ${p}`;
    let formulaB = `B = ${g}^${b} mod ${p}`;

    teachingOverlayPanel.innerHTML = `
      <div class="overlay-title">Key Exchange Teaching Overlay</div>
      <div class="overlay-caption">Diffie–Hellman lets two parties derive the same shared secret without sending that secret directly.</div>

      <div class="overlay-pipeline">
        <div class="overlay-stage-box active">Choose p, g</div>
        <div class="overlay-arrow">→</div>
        <div class="overlay-stage-box">Alice: ${escapeHTML(formulaA)}</div>
        <div class="overlay-arrow">→</div>
        <div class="overlay-stage-box">Bob: ${escapeHTML(formulaB)}</div>
        <div class="overlay-arrow">→</div>
        <div class="overlay-stage-box active">Shared Secret</div>
      </div>

      <div class="overlay-caption" style="margin-top:1rem;">
        Both sides exchange only A and B publicly, then compute the same final secret independently.
      </div>
    `;
  }

  function renderOverlay() {
    if (!teachingOverlayPanel) return;

    const currentView = document.querySelector(".app-view.active")?.id || "overviewView";

    if (currentView === "keyExchangeView") {
      renderDiffieHellmanOverlay();
      return;
    }

    const algo = getCurrentAlgorithm();
    const process = state.latestProcess && state.latestProcess.summary?.algorithm === algo
      ? state.latestProcess
      : null;

    switch (algo) {
      case "caesar":
        renderCaesarOverlay(process);
        break;
      case "vigenere":
        renderVigenereOverlay(process);
        break;
      case "playfair":
        renderPlayfairOverlay(process);
        break;
      case "hill":
        renderHillOverlay(process);
        break;
      case "railfence":
        renderRailFenceOverlay(process);
        break;
      case "columnar":
        renderColumnarOverlay(process);
        break;
      default:
        renderGenericModernOverlay(process);
        break;
    }
  }

  function openGlossary() {
    if (!glossaryModal) return;
    glossaryModal.classList.remove("hidden");
    glossaryModal.setAttribute("aria-hidden", "false");
    renderGlossary(glossarySearch?.value || "");
    setTimeout(() => glossarySearch?.focus(), 30);
  }

  function closeGlossary() {
    if (!glossaryModal) return;
    glossaryModal.classList.add("hidden");
    glossaryModal.setAttribute("aria-hidden", "true");
  }

  function renderGlossary(query = "") {
    if (!glossaryList) return;
    const q = query.trim().toLowerCase();

    const filtered = GLOSSARY.filter(item =>
      !q ||
      item.term.toLowerCase().includes(q) ||
      item.definition.toLowerCase().includes(q) ||
      item.category.toLowerCase().includes(q)
    );

    if (!filtered.length) {
      glossaryList.innerHTML = `
        <div class="glossary-item">
          <div class="glossary-item-head">
            <h4>No glossary terms found</h4>
            <span class="glossary-category">Search</span>
          </div>
          <p>Try another term such as plaintext, modulus, key exchange, or digital signature.</p>
        </div>
      `;
      return;
    }

    glossaryList.innerHTML = filtered.map(item => `
      <div class="glossary-item">
        <div class="glossary-item-head">
          <h4>${escapeHTML(item.term)}</h4>
          <span class="glossary-category">${escapeHTML(item.category)}</span>
        </div>
        <p>${escapeHTML(item.definition)}</p>
      </div>
    `).join("");
  }

  function patchVisualizationHooks() {
    if (!window.CryptoVisuals || window.CryptoVisuals.__guidedLearningPatched) return;

    const originalLoad = window.CryptoVisuals.loadProcess?.bind(window.CryptoVisuals);
    const originalClear = window.CryptoVisuals.clear?.bind(window.CryptoVisuals);

    if (originalLoad) {
      window.CryptoVisuals.loadProcess = function(process, options) {
        const result = originalLoad(process, options);
        state.latestProcess = process;
        state.latestAlgorithm = process?.summary?.algorithm || getCurrentAlgorithm();
        renderWalkthrough();
        renderOverlay();
        return result;
      };
    }

    if (originalClear) {
      window.CryptoVisuals.clear = function() {
        const result = originalClear();
        state.latestProcess = null;
        renderWalkthrough();
        renderOverlay();
        return result;
      };
    }

    window.CryptoVisuals.__guidedLearningPatched = true;
  }

  function bindEvents() {
    walkthroughToggle?.addEventListener("change", () => {
      state.walkthroughEnabled = !!walkthroughToggle.checked;
      renderWalkthrough();
    });

    walkthroughPrevBtn?.addEventListener("click", () => {
      const steps = getWalkthroughSteps();
      state.walkthroughStep = Math.max(0, state.walkthroughStep - 1);
      if (state.walkthroughStep >= steps.length) {
        state.walkthroughStep = steps.length - 1;
      }
      renderWalkthrough();
    });

    walkthroughNextBtn?.addEventListener("click", () => {
      const steps = getWalkthroughSteps();
      state.walkthroughStep = Math.min(steps.length - 1, state.walkthroughStep + 1);
      renderWalkthrough();
    });

    walkthroughResetBtn?.addEventListener("click", () => {
      state.walkthroughStep = 0;
      renderWalkthrough();
    });

    algorithmSelect?.addEventListener("change", () => {
      state.walkthroughStep = 0;
      renderWalkthrough();
      renderOverlay();
    });

    algorithmCards.forEach(card => {
      card.addEventListener("click", () => {
        setTimeout(() => {
          state.walkthroughStep = 0;
          renderWalkthrough();
          renderOverlay();
        }, 0);
      });
    });

    modeButtons.forEach(btn => {
      btn.addEventListener("click", () => {
        setTimeout(() => {
          renderWalkthrough();
          renderOverlay();
        }, 0);
      });
    });

    document.addEventListener("icl:algorithm-changed", () => {
      state.walkthroughStep = 0;
      renderWalkthrough();
      renderOverlay();
    });

    document.addEventListener("icl:workspace-cleared", () => {
      state.latestProcess = null;
      renderWalkthrough();
      renderOverlay();
    });

    document.addEventListener("icl:process-complete", (e) => {
      state.latestProcess = e.detail?.process || null;
      renderWalkthrough();
      renderOverlay();
    });

    sectionTabs.forEach(tab => {
      tab.addEventListener("click", () => {
        setTimeout(() => {
          state.walkthroughStep = 0;
          renderWalkthrough();
          renderOverlay();
        }, 20);
      });
    });

    dhGenerateBtn?.addEventListener("click", () => {
      setTimeout(() => {
        renderWalkthrough();
        renderOverlay();
      }, 60);
    });

    dhStartBtn?.addEventListener("click", () => {
      setTimeout(() => {
        renderWalkthrough();
        renderOverlay();
      }, 60);
    });

    dhNextBtn?.addEventListener("click", () => {
      setTimeout(() => {
        renderWalkthrough();
        renderOverlay();
      }, 60);
    });

    dhResetBtn?.addEventListener("click", () => {
      setTimeout(() => {
        renderWalkthrough();
        renderOverlay();
      }, 60);
    });

    openGlossaryBtn?.addEventListener("click", openGlossary);
    closeGlossaryBtn?.addEventListener("click", closeGlossary);
    glossaryBackdrop?.addEventListener("click", closeGlossary);

    glossarySearch?.addEventListener("input", () => {
      renderGlossary(glossarySearch.value);
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeGlossary();
    });
  }

  function init() {
    patchVisualizationHooks();
    bindEvents();
    renderWalkthrough();
    renderOverlay();
    renderGlossary("");
  }

  init();
})();