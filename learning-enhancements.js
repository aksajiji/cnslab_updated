/* =========================================================
   Interactive Cryptography Lab
   Updated learning-enhancements.js

   Adds:
   - Dynamic Input Guidance
   - Try Example button
   - Security Strength Indicator
   - Input validation wrapper around algorithm processing
   - Step-by-Step Explanation panel integration
   - Diffie–Hellman validation guard
   ========================================================= */

(() => {
  "use strict";

  const algorithmSelect = document.getElementById("algorithmSelect");
  const algorithmCards = Array.from(document.querySelectorAll(".algo-card"));
  const inputText = document.getElementById("inputText");
  const tryExampleBtn = document.getElementById("tryExampleBtn");
  const educationalModeToggle = document.getElementById("educationalModeToggle");

  const guidancePlaintext = document.getElementById("guidancePlaintext");
  const guidanceKey = document.getElementById("guidanceKey");
  const guidanceConstraints = document.getElementById("guidanceConstraints");
  const guidanceHandling = document.getElementById("guidanceHandling");
  const guidanceExample = document.getElementById("guidanceExample");

  const validationFeedback = document.getElementById("validationFeedback");
  const processExplanationPanel = document.getElementById("processExplanationPanel");

  const securityStrengthLabel = document.getElementById("securityStrengthLabel");
  const securityStrengthFill = document.getElementById("securityStrengthFill");
  const securityStrengthHint = document.getElementById("securityStrengthHint");

  const dhStartBtn = document.getElementById("dhStartBtn");
  const dhNextBtn = document.getElementById("dhNextBtn");
  const dhResetBtn = document.getElementById("dhResetBtn");
  const dhPrime = document.getElementById("dhPrime");
  const dhGenerator = document.getElementById("dhGenerator");
  const dhAlicePrivate = document.getElementById("dhAlicePrivate");
  const dhBobPrivate = document.getElementById("dhBobPrivate");
  const dhValidationFeedback = document.getElementById("dhValidationFeedback");

  const modeButtons = Array.from(document.querySelectorAll(".mode-btn"));

  const HELP_DATA = {
    caesar: {
      input: "Alphabetic text is recommended. At least one letter should be present.",
      key: "Shift must be an integer from 0 to 25.",
      constraints: "Only letters are shifted. Standard Caesar uses a shift in the range 0–25.",
      handling: "Spaces, punctuation, and digits are preserved unchanged.",
      exampleText: "HELLO WORLD",
      exampleFields: { caesarShift: "3" },
      exampleMode: "encrypt",
      exampleLabel: "HELLO WORLD with shift 3",
      strength: {
        level: 1,
        label: "Very Weak",
        hint: "Trivial brute force and frequency analysis make this cipher insecure."
      }
    },

    monoalphabetic: {
      input: "Alphabetic text is expected. At least one letter should appear in the message.",
      key: "Provide a 26-letter substitution alphabet with no repeated letters.",
      constraints: "The key must contain exactly 26 unique alphabetic letters.",
      handling: "Spaces and punctuation are preserved, but only letters are substituted.",
      exampleText: "HELLO WORLD",
      exampleFields: { monoKey: "QWERTYUIOPASDFGHJKLZXCVBNM" },
      exampleMode: "encrypt",
      exampleLabel: "HELLO WORLD with a full substitution alphabet",
      strength: {
        level: 1,
        label: "Very Weak",
        hint: "Statistical attacks can recover the substitution mapping."
      }
    },

    affine: {
      input: "Alphabetic text is recommended. At least one letter is required.",
      key: "Both a and b must be integers.",
      constraints: "a must satisfy gcd(a,26)=1 or the cipher cannot be decrypted.",
      handling: "Non-letter characters remain unchanged.",
      exampleText: "AFFINE CIPHER",
      exampleFields: { affineA: "5", affineB: "8" },
      exampleMode: "encrypt",
      exampleLabel: "AFFINE CIPHER with a=5 and b=8",
      strength: {
        level: 1,
        label: "Very Weak",
        hint: "Mathematically interesting, but still easy to break."
      }
    },

    playfair: {
      input: "Alphabetic text is expected. Repeated letters in a pair may trigger filler insertion.",
      key: "Keyword must contain alphabetic characters.",
      constraints: "I and J are commonly merged. Plaintext is processed in digraphs.",
      handling: "Spaces and punctuation are removed in the normalized Playfair process.",
      exampleText: "BALLOON",
      exampleFields: { playfairKey: "MONARCHY" },
      exampleMode: "encrypt",
      exampleLabel: "BALLOON with keyword MONARCHY",
      strength: {
        level: 2,
        label: "Weak / Historic",
        hint: "Historically stronger than Caesar, but obsolete today."
      }
    },

    vigenere: {
      input: "Alphabetic text is recommended. At least one letter should be present.",
      key: "Keyword must contain alphabetic characters only.",
      constraints: "Short or repeated keywords are weak and easier to attack.",
      handling: "Spaces and punctuation are preserved visually, but only letters are shifted.",
      exampleText: "ATTACKATDAWN",
      exampleFields: { vigenereKey: "LEMON" },
      exampleMode: "encrypt",
      exampleLabel: "ATTACKATDAWN with keyword LEMON",
      strength: {
        level: 2,
        label: "Weak / Historic",
        hint: "Keyword repetition creates detectable patterns."
      }
    },

    hill: {
      input: "Alphabetic plaintext is expected and processed in blocks.",
      key: "Use a 2×2 or 3×3 invertible matrix.",
      constraints: "The determinant must be invertible modulo 26.",
      handling: "Input is normalized to letters only and may be padded with X.",
      exampleText: "HELP",
      exampleFields: { hillKey: "3 3; 2 5" },
      exampleMode: "encrypt",
      exampleLabel: "HELP using matrix 3 3; 2 5",
      strength: {
        level: 2,
        label: "Weak / Educational",
        hint: "Excellent for matrix math learning, not for modern security."
      }
    },

    railfence: {
      input: "Any text can be used, but meaningful text works best for learning.",
      key: "Rails must be an integer greater than or equal to 2.",
      constraints: "Very small rail counts are easy to brute force.",
      handling: "Characters are rearranged by position; letters themselves are unchanged.",
      exampleText: "WEAREDISCOVERED",
      exampleFields: { railFenceRails: "3" },
      exampleMode: "encrypt",
      exampleLabel: "WEAREDISCOVERED with 3 rails",
      strength: {
        level: 1,
        label: "Very Weak",
        hint: "Simple positional rearrangement does not provide real security."
      }
    },

    columnar: {
      input: "Any message can be arranged into the keyword grid.",
      key: "Keyword must contain alphabetic letters.",
      constraints: "Short or obvious keywords weaken the transposition.",
      handling: "Text is written row-by-row and read by sorted column order.",
      exampleText: "WEAREDISCOVEREDFLEEATONCE",
      exampleFields: { columnarKey: "ZEBRA" },
      exampleMode: "encrypt",
      exampleLabel: "WEAREDISCOVEREDFLEEATONCE with keyword ZEBRA",
      strength: {
        level: 1,
        label: "Very Weak",
        hint: "Only rearranges positions; structure still leaks."
      }
    },

    des: {
      input: "Any text can be used in this educational DES-style demo.",
      key: "Provide a non-empty secret key.",
      constraints: "This project uses an educational Feistel-style DES demonstration.",
      handling: "Data is padded into 8-byte blocks in the educational demo.",
      exampleText: "HELLO DES",
      exampleFields: { desKey: "DESKey12" },
      exampleMode: "encrypt",
      exampleLabel: "HELLO DES with DESKey12",
      strength: {
        level: 2,
        label: "Deprecated",
        hint: "DES is obsolete and not safe for modern protection."
      }
    },

    "3des": {
      input: "Any text can be used in the educational 3DES demonstration.",
      key: "Provide a non-empty secret key; the demo derives internal stages from it.",
      constraints: "Legacy algorithm included mainly for historical learning.",
      handling: "Data is processed through three educational DES-style stages.",
      exampleText: "HELLO 3DES",
      exampleFields: { tripleDesKey: "12345678ABCDEFGH87654321" },
      exampleMode: "encrypt",
      exampleLabel: "HELLO 3DES using a sample triple-stage key",
      strength: {
        level: 3,
        label: "Legacy",
        hint: "Historically stronger than DES, but deprecated for new systems."
      }
    },

    aes: {
      input: "Any text can be encrypted using browser-side AES.",
      key: "Provide a non-empty secret or password-like value.",
      constraints: "Browser Web Crypto may require HTTPS or localhost.",
      handling: "A random IV is generated and returned with the ciphertext.",
      exampleText: "Modern encryption example",
      exampleFields: { aesKey: "MyStrongAESKey123" },
      exampleMode: "encrypt",
      exampleLabel: "Modern encryption example with a sample AES key",
      strength: {
        level: 5,
        label: "Strong / Modern",
        hint: "Modern practical security when used correctly."
      }
    },

    rc4: {
      input: "Any text may be used for this historical stream cipher demonstration.",
      key: "Provide a non-empty secret key.",
      constraints: "RC4 is deprecated and should not be used in new systems.",
      handling: "Output is shown in hexadecimal form during encryption.",
      exampleText: "STREAM CIPHER DEMO",
      exampleFields: { rc4Key: "streamkey" },
      exampleMode: "encrypt",
      exampleLabel: "STREAM CIPHER DEMO with RC4 key",
      strength: {
        level: 1,
        label: "Insecure",
        hint: "Deprecated due to keystream weaknesses."
      }
    },

    rsa: {
      input: "Plaintext is converted into small educational byte values in this lab.",
      key: "Encryption requires public key (e,n); decryption requires private key (d,n).",
      constraints: "Toy values are for learning only. Real RSA requires large keys and safe padding.",
      handling: "Ciphertext is displayed as modular exponentiation output blocks.",
      exampleText: "HELLO",
      exampleFields: { rsaPublicKey: "17,3233", rsaPrivateKey: "2753,3233" },
      exampleMode: "encrypt",
      exampleLabel: "HELLO using toy RSA values",
      strength: {
        level: 4,
        label: "Strong in Real Systems",
        hint: "Strong only with large keys and standard padding."
      }
    },

    elgamal: {
      input: "Use short text for this educational finite-field demonstration.",
      key: "Requires prime p, generator g, and public value y. Decryption also needs private x.",
      constraints: "p should be prime. Demo parameters are educational, not production-safe.",
      handling: "Ciphertext is shown as c1 and field-masked data blocks.",
      exampleText: "HELLO",
      exampleFields: { elgamalP: "467", elgamalG: "2", elgamalY: "32,5" },
      exampleMode: "encrypt",
      exampleLabel: "HELLO using educational ElGamal parameters",
      strength: {
        level: 4,
        label: "Strong in Proper Settings",
        hint: "Depends heavily on parameter quality and fresh randomness."
      }
    },

    ecc: {
      input: "Use short text for the educational ECC hybrid demonstration.",
      key: "Requires curve parameters. Encryption needs public information; decryption requires private scalar d.",
      constraints: "Toy curve values are educational only.",
      handling: "Ciphertext includes an ephemeral point and masked data.",
      exampleText: "HELLO",
      exampleFields: { eccParams: "p=97; a=2; b=3; G=3,6; Q=80,10; d=7; k=9" },
      exampleMode: "encrypt",
      exampleLabel: "HELLO using educational ECC parameters",
      strength: {
        level: 5,
        label: "Strong in Real Systems",
        hint: "Modern and efficient when using standard curves correctly."
      }
    }
  };

  function getCurrentAlgorithm() {
    return algorithmSelect?.value || "caesar";
  }

  function showValidation(message, type = "error", target = validationFeedback) {
    if (!target) return;
    target.classList.remove("hidden", "error", "info", "success");
    target.classList.add(type);
    target.innerHTML = escapeHTML(message);
  }

  function clearValidation(target = validationFeedback) {
    if (!target) return;
    target.classList.add("hidden");
    target.classList.remove("error", "info", "success");
    target.innerHTML = "";
  }

  function escapeHTML(str = "") {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function hasLetters(text) {
    return /[A-Za-z]/.test(text || "");
  }

  function isIntegerString(value) {
    return /^-?\d+$/.test(String(value).trim());
  }

  function isPrimeNumber(value) {
    const n = Number(value);
    if (!Number.isInteger(n) || n < 2) return false;
    for (let i = 2; i * i <= n; i++) {
      if (n % i === 0) return false;
    }
    return true;
  }

  function updateGuidance(algo) {
    const data = HELP_DATA[algo];
    if (!data) return;

    if (guidancePlaintext) guidancePlaintext.textContent = data.input;
    if (guidanceKey) guidanceKey.textContent = data.key;
    if (guidanceConstraints) guidanceConstraints.textContent = data.constraints;
    if (guidanceHandling) guidanceHandling.textContent = data.handling;
    if (guidanceExample) guidanceExample.textContent = data.exampleLabel;

    if (tryExampleBtn) {
      tryExampleBtn.textContent = "Try Example";
      tryExampleBtn.title = `Load a sample ${algo} example`;
    }

    updateStrengthIndicator(data.strength);

    if (inputText && data.exampleText) {
      inputText.placeholder = `Example: ${data.exampleText}`;
    }
  }

  function updateStrengthIndicator(strength) {
    if (!strength) return;
    if (securityStrengthLabel) securityStrengthLabel.textContent = strength.label;
    if (securityStrengthHint) securityStrengthHint.textContent = strength.hint;
    if (securityStrengthFill) {
      securityStrengthFill.className = `strength-fill strength-${strength.level}`;
    }
  }

  function setMode(mode) {
    const btn = document.querySelector(`.mode-btn[data-mode="${mode}"]`);
    btn?.click();
  }

  function applyExample() {
    const algo = getCurrentAlgorithm();
    const data = HELP_DATA[algo];
    if (!data) return;

    if (inputText) inputText.value = data.exampleText || "";

    Object.entries(data.exampleFields || {}).forEach(([id, value]) => {
      const el = document.getElementById(id);
      if (el) el.value = value;
    });

    if (data.exampleMode) setMode(data.exampleMode);

    clearValidation();
    showValidation(
      `Loaded example for ${window.THEORY_DATA?.[algo]?.title || algo}. You can now click ${data.exampleMode === "decrypt" ? "Decrypt" : "Encrypt"}.`,
      "info"
    );
  }

  function validateAlgorithmInput(algo, mode, input, keys) {
    switch (algo) {
      case "caesar":
        if (!hasLetters(input)) {
          return "Caesar cipher expects alphabetic text. Spaces and punctuation are allowed, but at least one letter is required.";
        }
        if (!Number.isInteger(Number(keys.shift)) || Number(keys.shift) < 0 || Number(keys.shift) > 25) {
          return "Caesar shift must be an integer between 0 and 25.";
        }
        return "";

      case "monoalphabetic":
        if (!hasLetters(input)) return "Monoalphabetic cipher expects alphabetic input.";
        if (!/^[A-Za-z]{26}$/.test(keys.key || "")) {
          return "Monoalphabetic key must contain exactly 26 alphabetic letters.";
        }
        if (new Set((keys.key || "").toUpperCase().split("")).size !== 26) {
          return "Monoalphabetic substitution alphabet must contain 26 unique letters with no duplicates.";
        }
        return "";

      case "affine":
        if (!hasLetters(input)) return "Affine cipher expects alphabetic input.";
        if (!isIntegerString(keys.a) || !isIntegerString(keys.b)) {
          return "Affine cipher requires integer values for a and b.";
        }
        if (window.CryptoAlgorithms.utils.gcd(Number(keys.a), 26) !== 1) {
          return "Affine cipher requires gcd(a,26)=1. Try values like 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23, or 25.";
        }
        return "";

      case "playfair":
        if (!hasLetters(input)) return "Playfair cipher expects alphabetic input.";
        if (!/^[A-Za-z]+$/.test(keys.keyword || "")) {
          return "Playfair cipher requires an alphabetic keyword.";
        }
        return "";

      case "vigenere":
        if (!hasLetters(input)) return "Vigenère cipher expects alphabetic input.";
        if (!/^[A-Za-z]+$/.test(keys.keyword || "")) {
          return "Vigenère cipher requires an alphabetic keyword.";
        }
        return "";

      case "hill":
        if (!hasLetters(input)) return "Hill cipher expects alphabetic input.";
        if (!(keys.matrixKey || "").trim()) return "Hill cipher requires a matrix key.";
        try {
          const matrix = window.CryptoAlgorithms.matrixUtils.parseMatrixKey(keys.matrixKey);
          window.CryptoAlgorithms.matrixUtils.inverseMod26(matrix);
        } catch (err) {
          return err.message || "Invalid Hill cipher matrix.";
        }
        return "";

      case "railfence":
        if (!(input || "").trim()) return "Rail Fence cipher requires input text.";
        if (!Number.isInteger(Number(keys.rails)) || Number(keys.rails) < 2) {
          return "Rail Fence requires an integer number of rails greater than or equal to 2.";
        }
        return "";

      case "columnar":
        if (!(input || "").trim()) return "Columnar transposition requires input text.";
        if (!/^[A-Za-z]+$/.test(keys.keyword || "")) {
          return "Columnar transposition requires an alphabetic keyword.";
        }
        return "";

      case "des":
      case "3des":
      case "aes":
      case "rc4":
        if (!(input || "").trim()) return `${window.THEORY_DATA?.[algo]?.title || algo} requires input text.`;
        if (!(keys.key || "").trim()) return `${window.THEORY_DATA?.[algo]?.title || algo} requires a non-empty secret key.`;
        return "";

      case "rsa":
        if (!(input || "").trim()) return "RSA requires input text or ciphertext blocks.";
        if (mode === "encrypt") {
          if (!/^\s*\d+\s*,\s*\d+\s*$/.test(keys.publicKey || "")) {
            return "RSA encryption requires public key in the form e,n (example: 17,3233).";
          }
        } else {
          if (!/^\s*\d+\s*,\s*\d+\s*$/.test(keys.privateKey || "")) {
            return "RSA decryption requires private key in the form d,n (example: 2753,3233).";
          }
        }
        return "";

      case "elgamal":
        if (!(input || "").trim()) return "ElGamal requires text or ciphertext input.";
        if (!isPrimeNumber(keys.p)) return "ElGamal requires p to be a prime number.";
        if (!isIntegerString(keys.g) || Number(keys.g) <= 1) return "ElGamal requires g to be an integer greater than 1.";
        if (!(keys.yField || "").trim()) return "ElGamal requires public value y. For decryption, provide y,x.";
        if (mode === "decrypt" && !String(keys.yField).includes(",")) {
          return "For ElGamal decryption, provide y,x so the private value x is available.";
        }
        return "";

      case "ecc":
        if (!(input || "").trim()) return "ECC demo requires text or ciphertext input.";
        if (!(keys.params || "").includes("p=") || !(keys.params || "").includes("a=") || !(keys.params || "").includes("b=") || !(keys.params || "").includes("G=")) {
          return "ECC parameters must include at least p=, a=, b=, and G=.";
        }
        if (mode === "encrypt" && !(keys.params.includes("Q=") || keys.params.includes("q=") || keys.params.includes("d="))) {
          return "ECC encryption requires public point Q or enough parameters to derive it.";
        }
        if (mode === "decrypt" && !(keys.params.includes("d="))) {
          return "ECC decryption requires private scalar d in the parameter box.";
        }
        return "";

      default:
        return "";
    }
  }

  function renderExplanationPanel(process) {
    if (!processExplanationPanel) return;

    const steps = process?.steps || [];
    if (!steps.length) {
      processExplanationPanel.innerHTML = `
        <div class="placeholder-explanation">
          Run encryption or decryption to see a guided explanation of how the algorithm produced the result.
        </div>
      `;
      return;
    }

    processExplanationPanel.innerHTML = steps.map((step, index) => {
      const previewMappings = (step.mappings || []).slice(0, 8);
      const extraCount = Math.max(0, (step.mappings || []).length - previewMappings.length);

      return `
        <div class="explanation-step">
          <div class="explanation-index">${index + 1}</div>
          <div class="explanation-content">
            <h4>${escapeHTML(step.title || `Step ${index + 1}`)}</h4>
            <p>${escapeHTML(step.body || "")}</p>
            ${
              previewMappings.length
                ? `<div class="explanation-mini-list">
                    ${previewMappings.map(item => `<span class="explanation-mini-pill">${escapeHTML(item)}</span>`).join("")}
                    ${extraCount ? `<span class="explanation-mini-pill">+${extraCount} more</span>` : ""}
                   </div>`
                : ""
            }
          </div>
        </div>
      `;
    }).join("");
  }

  function validateDHInputs() {
    if (!isPrimeNumber(dhPrime?.value)) {
      return "Diffie–Hellman requires p to be a prime number. Try p = 23.";
    }
    if (!isIntegerString(dhGenerator?.value) || Number(dhGenerator.value) <= 1) {
      return "Diffie–Hellman requires g to be an integer greater than 1.";
    }
    if (!isIntegerString(dhAlicePrivate?.value) || Number(dhAlicePrivate.value) <= 0) {
      return "Alice private value a must be a positive integer.";
    }
    if (!isIntegerString(dhBobPrivate?.value) || Number(dhBobPrivate.value) <= 0) {
      return "Bob private value b must be a positive integer.";
    }
    return "";
  }

  function bindDHValidation() {
    const validateBeforeDH = (e) => {
      const error = validateDHInputs();
      if (error) {
        e.preventDefault();
        e.stopImmediatePropagation();
        showValidation(error, "error", dhValidationFeedback);
      } else {
        clearValidation(dhValidationFeedback);
      }
    };

    dhStartBtn?.addEventListener("click", validateBeforeDH, true);
    dhNextBtn?.addEventListener("click", validateBeforeDH, true);
    dhResetBtn?.addEventListener("click", () => clearValidation(dhValidationFeedback), true);
  }

  function patchAlgorithmValidation() {
    if (!window.CryptoAlgorithms?.processAlgorithm || window.CryptoAlgorithms.__learningEnhancementPatched) return;

    const originalProcess = window.CryptoAlgorithms.processAlgorithm.bind(window.CryptoAlgorithms);

    window.CryptoAlgorithms.processAlgorithm = async function(algo, mode, input, keys) {
      const error = validateAlgorithmInput(algo, mode, input, keys || {});
      if (error) {
        showValidation(error, "error");
        throw new Error(error);
      }

      clearValidation();
      const result = await originalProcess(algo, mode, input, keys);
      clearValidation();
      return result;
    };

    window.CryptoAlgorithms.__learningEnhancementPatched = true;
  }

  function patchVisualizationExplanation() {
    if (!window.CryptoVisuals || window.CryptoVisuals.__learningExplanationPatched) return;

    const originalLoad = window.CryptoVisuals.loadProcess?.bind(window.CryptoVisuals);
    const originalClear = window.CryptoVisuals.clear?.bind(window.CryptoVisuals);

    if (originalLoad) {
      window.CryptoVisuals.loadProcess = function(process, options) {
        const result = originalLoad(process, options);
        renderExplanationPanel(process);
        return result;
      };
    }

    if (originalClear) {
      window.CryptoVisuals.clear = function() {
        const result = originalClear();
        renderExplanationPanel(null);
        return result;
      };
    }

    window.CryptoVisuals.__learningExplanationPatched = true;
  }

  function refreshEnhancements() {
    const algo = getCurrentAlgorithm();
    updateGuidance(algo);
    clearValidation();
  }

  function bindAlgorithmSync() {
    algorithmSelect?.addEventListener("change", refreshEnhancements);

    algorithmCards.forEach(card => {
      card.addEventListener("click", () => {
        setTimeout(refreshEnhancements, 0);
      });
    });

    tryExampleBtn?.addEventListener("click", applyExample);

    educationalModeToggle?.addEventListener("change", () => {
      refreshEnhancements();
    });

    document.addEventListener("icl:algorithm-changed", () => {
      refreshEnhancements();
    });

    document.addEventListener("icl:workspace-cleared", () => {
      renderExplanationPanel(null);
      clearValidation();
    });

    document.addEventListener("icl:process-complete", (e) => {
      renderExplanationPanel(e.detail?.process || null);
      clearValidation();
    });
  }

  function init() {
    refreshEnhancements();
    patchAlgorithmValidation();
    patchVisualizationExplanation();
    bindAlgorithmSync();
    bindDHValidation();
    renderExplanationPanel(null);
  }

  init();
})();