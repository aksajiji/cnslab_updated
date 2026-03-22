/* =========================================================
   CryptoLab
   Updated ux-math-enhancements.js

   Adds:
   - Tooltips on labels
   - Inline hints
   - Better field-level validation UX
   - MathJax formula rendering
   ========================================================= */

(() => {
  "use strict";

  function escapeHTML(str = "") {
    return String(str)
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  const algorithmSelect = document.getElementById("algorithmSelect");
  const algorithmCards = Array.from(document.querySelectorAll(".algo-card"));
  const inputText = document.getElementById("inputText");
  const encryptBtn = document.getElementById("encryptBtn");
  const decryptBtn = document.getElementById("decryptBtn");
  const generateKeysBtn = document.getElementById("generateKeysBtn");
  const useOutputAsInputBtn = document.getElementById("useOutputAsInputBtn");

  const validationFeedback = document.getElementById("validationFeedback");
  const dhValidationFeedback = document.getElementById("dhValidationFeedback");

  const encryptionFormula = document.getElementById("encryptionFormula");
  const decryptionFormula = document.getElementById("decryptionFormula");
  const formulaVariables = document.getElementById("formulaVariables");

  const dhPrime = document.getElementById("dhPrime");
  const dhGenerator = document.getElementById("dhGenerator");
  const dhAlicePrivate = document.getElementById("dhAlicePrivate");
  const dhBobPrivate = document.getElementById("dhBobPrivate");
  const dhGenerateBtn = document.getElementById("dhGenerateBtn");
  const dhStartBtn = document.getElementById("dhStartBtn");
  const dhNextBtn = document.getElementById("dhNextBtn");

  let tooltipEl = null;

  const FIELD_HINTS = {
    inputText: {
      title: "Message Input",
      tooltip: "Enter plaintext for encryption or ciphertext for decryption. Some algorithms normalize text to letters only, while others expect structured output like hex, integer blocks, or formatted ciphertext.",
      inline: "Use the Input Guide panel to confirm whether the selected algorithm expects alphabetic text, numeric values, matrices, key pairs, or encoded ciphertext."
    },

    caesarShift: {
      title: "Shift Value",
      tooltip: "An integer between 0 and 25. A value of 3 means A→D, B→E, and so on.",
      inline: "Use an integer from 0 to 25."
    },

    monoKey: {
      title: "Substitution Alphabet",
      tooltip: "Must contain exactly 26 unique alphabetic letters with no duplicates.",
      inline: "Example: QWERTYUIOPASDFGHJKLZXCVBNM."
    },

    affineA: {
      title: "Affine Parameter a",
      tooltip: "This must be invertible modulo 26. Common valid values are 1,3,5,7,9,11,15,17,19,21,23,25.",
      inline: "Important: gcd(a,26) must equal 1."
    },

    affineB: {
      title: "Affine Parameter b",
      tooltip: "An integer offset added after multiplication in the affine formula.",
      inline: "b can be any integer, but standard examples often use 8."
    },

    playfairKey: {
      title: "Playfair Keyword",
      tooltip: "Alphabetic keyword used to build the 5×5 matrix.",
      inline: "Only letters are needed. I and J are commonly merged."
    },

    vigenereKey: {
      title: "Vigenère Keyword",
      tooltip: "An alphabetic keyword repeated across the message to determine shifts.",
      inline: "Example: LEMON."
    },

    hillKey: {
      title: "Hill Matrix Key",
      tooltip: "Use a 2×2 or 3×3 square matrix. The determinant must be invertible modulo 26.",
      inline: "Example: 3 3; 2 5."
    },

    railFenceRails: {
      title: "Number of Rails",
      tooltip: "The zigzag path moves across this many rails.",
      inline: "Use an integer greater than or equal to 2."
    },

    columnarKey: {
      title: "Columnar Keyword",
      tooltip: "The keyword determines the order in which columns are read.",
      inline: "Use only letters. Example: ZEBRA."
    },

    desKey: {
      title: "DES Demo Key",
      tooltip: "Educational DES-style demo key used to derive internal Feistel round behavior.",
      inline: "This is an educational legacy-cipher demonstration."
    },

    tripleDesKey: {
      title: "3DES Demo Key",
      tooltip: "Educational key used to derive three DES-style stages.",
      inline: "This is for legacy educational understanding, not modern security."
    },

    aesKey: {
      title: "AES Secret",
      tooltip: "A non-empty string used as the secret input for browser-side AES key derivation.",
      inline: "Use a strong secret. AES works best on localhost or HTTPS."
    },

    rc4Key: {
      title: "RC4 Key",
      tooltip: "A non-empty key used for RC4 keystream generation.",
      inline: "RC4 is deprecated and insecure for modern use."
    },

    rsaPublicKey: {
      title: "RSA Public Key",
      tooltip: "Provide the key in the form e,n such as 17,3233.",
      inline: "Encryption uses the public key. Toy values here are educational only."
    },

    rsaPrivateKey: {
      title: "RSA Private Key",
      tooltip: "Provide the key in the form d,n such as 2753,3233.",
      inline: "Decryption uses the private key. Toy values are not secure."
    },

    elgamalP: {
      title: "Prime p",
      tooltip: "ElGamal requires a prime modulus p.",
      inline: "Use a prime number greater than 257 in this educational demo."
    },

    elgamalG: {
      title: "Generator g",
      tooltip: "A generator or suitable base value modulo p.",
      inline: "Use an integer greater than 1."
    },

    elgamalY: {
      title: "Public y / Optional x",
      tooltip: "For encryption provide y. For decryption provide y,x.",
      inline: "Example: 32,5 means y = 32 and x = 5 in the educational format."
    },

    eccParams: {
      title: "ECC Parameters",
      tooltip: "Provide educational parameters such as p=97; a=2; b=3; G=3,6; Q=80,10; d=7; k=9.",
      inline: "For encryption, public information such as Q is needed. For decryption, include private scalar d."
    },

    dhPrime: {
      title: "Prime Modulus p",
      tooltip: "Diffie–Hellman requires p to be prime.",
      inline: "Example: 23."
    },

    dhGenerator: {
      title: "Generator g",
      tooltip: "Base value used by both parties to derive public values.",
      inline: "Example: 5."
    },

    dhAlicePrivate: {
      title: "Alice Private Value a",
      tooltip: "A positive integer known only to Alice.",
      inline: "Example: 6."
    },

    dhBobPrivate: {
      title: "Bob Private Value b",
      tooltip: "A positive integer known only to Bob.",
      inline: "Example: 15."
    }
  };

  const FORMULA_TEX = {
    caesar: {
      enc: String.raw`\[
        E(x) = (x + k)\bmod 26
      \]`,
      dec: String.raw`\[
        D(x) = (x - k)\bmod 26
      \]`
    },

    monoalphabetic: {
      enc: String.raw`\[
        E(x) = f(x)
      \]`,
      dec: String.raw`\[
        D(y) = f^{-1}(y)
      \]`
    },

    affine: {
      enc: String.raw`\[
        E(x) = (ax + b)\bmod 26
      \]`,
      dec: String.raw`\[
        D(x) = a^{-1}(x-b)\bmod 26
      \]`
    },

    playfair: {
      enc: String.raw`\[
        \text{Encrypt digraphs using row, column, and rectangle rules}
      \]`,
      dec: String.raw`\[
        \text{Reverse the same digraph rules for decryption}
      \]`
    },

    vigenere: {
      enc: String.raw`\[
        E(p_i) = (p_i + k_i)\bmod 26
      \]`,
      dec: String.raw`\[
        D(c_i) = (c_i - k_i)\bmod 26
      \]`
    },

    hill: {
      enc: String.raw`\[
        C = KP \pmod{26}
      \]`,
      dec: String.raw`\[
        P = K^{-1}C \pmod{26}
      \]`
    },

    railfence: {
      enc: String.raw`\[
        \text{Write plaintext across } r \text{ rails in zigzag form}
      \]`,
      dec: String.raw`\[
        \text{Reconstruct zigzag positions and read diagonally}
      \]`
    },

    columnar: {
      enc: String.raw`\[
        \text{Arrange text in a grid and read columns by keyword order}
      \]`,
      dec: String.raw`\[
        \text{Restore column lengths and original order, then read rows}
      \]`
    },

    des: {
      enc: String.raw`\[
        L_{i+1}=R_i,\qquad R_{i+1}=L_i\oplus F(R_i,K_i)
      \]`,
      dec: String.raw`\[
        \text{Use reversed round keys}
      \]`
    },

    "3des": {
      enc: String.raw`\[
        C = E_{K_3}(D_{K_2}(E_{K_1}(P)))
      \]`,
      dec: String.raw`\[
        P = D_{K_1}(E_{K_2}(D_{K_3}(C)))
      \]`
    },

    aes: {
      enc: String.raw`\[
        \text{AES uses repeated substitution, permutation, and round-key addition}
      \]`,
      dec: String.raw`\[
        \text{AES uses inverse rounds with matching keys}
      \]`
    },

    rc4: {
      enc: String.raw`\[
        C = P \oplus K_s
      \]`,
      dec: String.raw`\[
        P = C \oplus K_s
      \]`
    },

    rsa: {
      enc: String.raw`\[
        C = M^e \bmod n
      \]`,
      dec: String.raw`\[
        M = C^d \bmod n
      \]`
    },

    elgamal: {
      enc: String.raw`\[
        c_1 = g^k \bmod p,\qquad c_2 = m\cdot y^k \bmod p
      \]`,
      dec: String.raw`\[
        m = c_2\cdot(c_1^x)^{-1}\bmod p
      \]`
    },

    ecc: {
      enc: String.raw`\[
        C_1 = kG,\qquad S = kQ
      \]`,
      dec: String.raw`\[
        S = dC_1
      \]`
    }
  };

  function ensureTooltip() {
    if (tooltipEl) return tooltipEl;
    tooltipEl = document.createElement("div");
    tooltipEl.className = "smart-tooltip";
    document.body.appendChild(tooltipEl);
    return tooltipEl;
  }

  function showTooltip(target, title, text) {
    const el = ensureTooltip();
    el.innerHTML = `
      <strong>${escapeHTML(title)}</strong>
      <div>${escapeHTML(text)}</div>
    `;

    const rect = target.getBoundingClientRect();
    const top = rect.bottom + window.scrollY + 10;
    const left = Math.min(
      window.scrollX + rect.left,
      window.scrollX + window.innerWidth - 320
    );

    el.style.top = `${top}px`;
    el.style.left = `${Math.max(12, left)}px`;

    requestAnimationFrame(() => el.classList.add("visible"));
  }

  function hideTooltip() {
    if (!tooltipEl) return;
    tooltipEl.classList.remove("visible");
  }

  function attachTooltipToLabel(fieldId) {
    const meta = FIELD_HINTS[fieldId];
    if (!meta) return;

    const label = document.querySelector(`.field-label[for="${fieldId}"]`);
    if (!label || label.dataset.tooltipAttached === "true") return;

    const originalText = label.textContent.trim();
    label.textContent = "";
    label.dataset.tooltipAttached = "true";

    const wrapper = document.createElement("span");
    wrapper.className = "label-with-tip";

    const textSpan = document.createElement("span");
    textSpan.textContent = originalText;

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "field-tip-btn";
    btn.textContent = "i";
    btn.setAttribute("aria-label", `Help for ${originalText}`);

    btn.addEventListener("mouseenter", () => showTooltip(btn, meta.title, meta.tooltip));
    btn.addEventListener("mouseleave", hideTooltip);
    btn.addEventListener("focus", () => showTooltip(btn, meta.title, meta.tooltip));
    btn.addEventListener("blur", hideTooltip);
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      showTooltip(btn, meta.title, meta.tooltip);
      setTimeout(hideTooltip, 2600);
    });

    wrapper.appendChild(textSpan);
    wrapper.appendChild(btn);
    label.appendChild(wrapper);
  }

  function attachAllTooltips() {
    Object.keys(FIELD_HINTS).forEach(attachTooltipToLabel);
  }

  function removeAllInlineHints() {
    document.querySelectorAll(".inline-field-hint[data-generated-hint='true']").forEach(el => el.remove());
  }

  function addInlineHintForField(fieldId) {
    const meta = FIELD_HINTS[fieldId];
    const field = document.getElementById(fieldId);
    if (!meta || !field) return;

    const old = document.querySelector(`.inline-field-hint[data-for="${fieldId}"]`);
    if (old) old.remove();

    const hint = document.createElement("div");
    hint.className = "inline-field-hint";
    hint.dataset.generatedHint = "true";
    hint.dataset.for = fieldId;
    hint.textContent = meta.inline;

    field.insertAdjacentElement("afterend", hint);
  }

  function getActiveFieldsForAlgorithm(algo) {
    switch (algo) {
      case "caesar":
        return ["inputText", "caesarShift"];
      case "monoalphabetic":
        return ["inputText", "monoKey"];
      case "affine":
        return ["inputText", "affineA", "affineB"];
      case "playfair":
        return ["inputText", "playfairKey"];
      case "vigenere":
        return ["inputText", "vigenereKey"];
      case "hill":
        return ["inputText", "hillKey"];
      case "railfence":
        return ["inputText", "railFenceRails"];
      case "columnar":
        return ["inputText", "columnarKey"];
      case "des":
        return ["inputText", "desKey"];
      case "3des":
        return ["inputText", "tripleDesKey"];
      case "aes":
        return ["inputText", "aesKey"];
      case "rc4":
        return ["inputText", "rc4Key"];
      case "rsa":
        return ["inputText", "rsaPublicKey", "rsaPrivateKey"];
      case "elgamal":
        return ["inputText", "elgamalP", "elgamalG", "elgamalY"];
      case "ecc":
        return ["inputText", "eccParams"];
      default:
        return ["inputText"];
    }
  }

  function renderInlineHints() {
    removeAllInlineHints();
    const algo = algorithmSelect?.value || "caesar";
    getActiveFieldsForAlgorithm(algo).forEach(addInlineHintForField);
    ["dhPrime", "dhGenerator", "dhAlicePrivate", "dhBobPrivate"].forEach(addInlineHintForField);
  }

  function clearFieldState(fieldId) {
    const field = document.getElementById(fieldId);
    if (field) field.classList.remove("field-invalid", "field-valid");
    const err = document.querySelector(`.field-error-text[data-for="${fieldId}"]`);
    if (err) err.remove();
  }

  function clearAllFieldStates() {
    Object.keys(FIELD_HINTS).forEach(clearFieldState);
  }

  function setFieldError(fieldId, message) {
    const field = document.getElementById(fieldId);
    if (!field) return;

    clearFieldState(fieldId);
    field.classList.add("field-invalid");

    const box = document.createElement("div");
    box.className = "field-error-text error";
    box.dataset.for = fieldId;
    box.textContent = message;

    field.insertAdjacentElement("afterend", box);
  }

  function markFieldValid(fieldId) {
    const field = document.getElementById(fieldId);
    if (!field) return;
    field.classList.remove("field-invalid");
    field.classList.add("field-valid");
  }

  function showPanelValidation(message, type = "error", target = validationFeedback) {
    if (!target) return;
    target.classList.remove("hidden", "error", "info", "success");
    target.classList.add(type);
    target.textContent = message;
  }

  function clearPanelValidation(target = validationFeedback) {
    if (!target) return;
    target.classList.add("hidden");
    target.classList.remove("error", "info", "success");
    target.textContent = "";
  }

  function isIntegerString(value) {
    return /^-?\d+$/.test(String(value).trim());
  }

  function hasLetters(text) {
    return /[A-Za-z]/.test(text || "");
  }

  function isPrime(n) {
    const num = Number(n);
    if (!Number.isInteger(num) || num < 2) return false;
    for (let i = 2; i * i <= num; i++) {
      if (num % i === 0) return false;
    }
    return true;
  }

  function collectKeys(algo) {
    switch (algo) {
      case "caesar":
        return { shift: document.getElementById("caesarShift")?.value || "" };
      case "monoalphabetic":
        return { key: document.getElementById("monoKey")?.value || "" };
      case "affine":
        return {
          a: document.getElementById("affineA")?.value || "",
          b: document.getElementById("affineB")?.value || ""
        };
      case "playfair":
        return { keyword: document.getElementById("playfairKey")?.value || "" };
      case "vigenere":
        return { keyword: document.getElementById("vigenereKey")?.value || "" };
      case "hill":
        return { matrixKey: document.getElementById("hillKey")?.value || "" };
      case "railfence":
        return { rails: document.getElementById("railFenceRails")?.value || "" };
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
        return { params: document.getElementById("eccParams")?.value || "" };
      default:
        return {};
    }
  }

  function validateCurrentSelection(mode) {
    clearAllFieldStates();
    clearPanelValidation(validationFeedback);

    const algo = algorithmSelect?.value || "caesar";
    const input = inputText?.value || "";
    const keys = collectKeys(algo);

    const fail = (fieldId, message) => {
      setFieldError(fieldId, message);
      showPanelValidation(message, "error", validationFeedback);
      return { valid: false, message };
    };

    switch (algo) {
      case "caesar":
        if (!hasLetters(input)) return fail("inputText", "Caesar cipher requires text containing at least one alphabetic character.");
        if (!Number.isInteger(Number(keys.shift)) || Number(keys.shift) < 0 || Number(keys.shift) > 25) {
          return fail("caesarShift", "Shift must be an integer between 0 and 25.");
        }
        markFieldValid("inputText");
        markFieldValid("caesarShift");
        break;

      case "monoalphabetic":
        if (!hasLetters(input)) return fail("inputText", "Monoalphabetic cipher expects alphabetic input.");
        if (!/^[A-Za-z]{26}$/.test(keys.key || "")) {
          return fail("monoKey", "Substitution alphabet must contain exactly 26 alphabetic characters.");
        }
        if (new Set((keys.key || "").toUpperCase().split("")).size !== 26) {
          return fail("monoKey", "Substitution alphabet must contain 26 unique letters with no duplicates.");
        }
        markFieldValid("inputText");
        markFieldValid("monoKey");
        break;

      case "affine":
        if (!hasLetters(input)) return fail("inputText", "Affine cipher expects alphabetic input.");
        if (!isIntegerString(keys.a)) return fail("affineA", "Parameter a must be an integer.");
        if (!isIntegerString(keys.b)) return fail("affineB", "Parameter b must be an integer.");
        if (window.CryptoAlgorithms.utils.gcd(Number(keys.a), 26) !== 1) {
          return fail("affineA", "Parameter a must satisfy gcd(a,26)=1.");
        }
        markFieldValid("inputText");
        markFieldValid("affineA");
        markFieldValid("affineB");
        break;

      case "playfair":
        if (!hasLetters(input)) return fail("inputText", "Playfair cipher expects alphabetic input.");
        if (!/^[A-Za-z]+$/.test(keys.keyword || "")) {
          return fail("playfairKey", "Playfair keyword must contain letters only.");
        }
        markFieldValid("inputText");
        markFieldValid("playfairKey");
        break;

      case "vigenere":
        if (!hasLetters(input)) return fail("inputText", "Vigenère cipher expects alphabetic input.");
        if (!/^[A-Za-z]+$/.test(keys.keyword || "")) {
          return fail("vigenereKey", "Vigenère keyword must contain letters only.");
        }
        markFieldValid("inputText");
        markFieldValid("vigenereKey");
        break;

      case "hill":
        if (!hasLetters(input)) return fail("inputText", "Hill cipher expects alphabetic input.");
        if (!(keys.matrixKey || "").trim()) return fail("hillKey", "Hill cipher requires a matrix key.");
        try {
          const matrix = window.CryptoAlgorithms.matrixUtils.parseMatrixKey(keys.matrixKey);
          window.CryptoAlgorithms.matrixUtils.inverseMod26(matrix);
        } catch (err) {
          return fail("hillKey", err.message || "Invalid Hill matrix.");
        }
        markFieldValid("inputText");
        markFieldValid("hillKey");
        break;

      case "railfence":
        if (!(input || "").trim()) return fail("inputText", "Rail Fence cipher requires input text.");
        if (!Number.isInteger(Number(keys.rails)) || Number(keys.rails) < 2) {
          return fail("railFenceRails", "Number of rails must be an integer greater than or equal to 2.");
        }
        markFieldValid("inputText");
        markFieldValid("railFenceRails");
        break;

      case "columnar":
        if (!(input || "").trim()) return fail("inputText", "Columnar transposition requires input text.");
        if (!/^[A-Za-z]+$/.test(keys.keyword || "")) {
          return fail("columnarKey", "Columnar keyword must contain letters only.");
        }
        markFieldValid("inputText");
        markFieldValid("columnarKey");
        break;

      case "des":
        if (!(input || "").trim()) return fail("inputText", "DES demo requires input text.");
        if (!(keys.key || "").trim()) return fail("desKey", "DES demo requires a non-empty key.");
        markFieldValid("inputText");
        markFieldValid("desKey");
        break;

      case "3des":
        if (!(input || "").trim()) return fail("inputText", "3DES demo requires input text.");
        if (!(keys.key || "").trim()) return fail("tripleDesKey", "3DES demo requires a non-empty key.");
        markFieldValid("inputText");
        markFieldValid("tripleDesKey");
        break;

      case "aes":
        if (!(input || "").trim()) return fail("inputText", "AES requires input text.");
        if (!(keys.key || "").trim()) return fail("aesKey", "AES requires a non-empty secret.");
        markFieldValid("inputText");
        markFieldValid("aesKey");
        break;

      case "rc4":
        if (!(input || "").trim()) return fail("inputText", "RC4 requires input text.");
        if (!(keys.key || "").trim()) return fail("rc4Key", "RC4 requires a non-empty key.");
        markFieldValid("inputText");
        markFieldValid("rc4Key");
        break;

      case "rsa":
        if (!(input || "").trim()) return fail("inputText", "RSA requires input text or ciphertext blocks.");
        if (mode === "encrypt") {
          if (!/^\s*\d+\s*,\s*\d+\s*$/.test(keys.publicKey || "")) {
            return fail("rsaPublicKey", "RSA public key must be in the form e,n such as 17,3233.");
          }
          markFieldValid("rsaPublicKey");
        } else {
          if (!/^\s*\d+\s*,\s*\d+\s*$/.test(keys.privateKey || "")) {
            return fail("rsaPrivateKey", "RSA private key must be in the form d,n such as 2753,3233.");
          }
          markFieldValid("rsaPrivateKey");
        }
        markFieldValid("inputText");
        break;

      case "elgamal":
        if (!(input || "").trim()) return fail("inputText", "ElGamal requires text or ciphertext input.");
        if (!isPrime(keys.p)) return fail("elgamalP", "ElGamal requires p to be a prime number.");
        if (!isIntegerString(keys.g) || Number(keys.g) <= 1) return fail("elgamalG", "Generator g must be an integer greater than 1.");
        if (!(keys.yField || "").trim()) return fail("elgamalY", "Provide y for encryption, or y,x for decryption.");
        if (mode === "decrypt" && !String(keys.yField).includes(",")) {
          return fail("elgamalY", "For decryption, provide y,x so the private value x is available.");
        }
        markFieldValid("inputText");
        markFieldValid("elgamalP");
        markFieldValid("elgamalG");
        markFieldValid("elgamalY");
        break;

      case "ecc":
        if (!(input || "").trim()) return fail("inputText", "ECC demo requires text or ciphertext input.");
        if (!(keys.params || "").includes("p=") || !(keys.params || "").includes("a=") || !(keys.params || "").includes("b=") || !(keys.params || "").includes("G=")) {
          return fail("eccParams", "ECC parameters must include at least p=, a=, b=, and G=.");
        }
        if (mode === "decrypt" && !(keys.params || "").includes("d=")) {
          return fail("eccParams", "ECC decryption requires private scalar d in the parameters.");
        }
        markFieldValid("inputText");
        markFieldValid("eccParams");
        break;
    }

    clearPanelValidation(validationFeedback);
    return { valid: true, message: "" };
  }

  function validateDH() {
    clearPanelValidation(dhValidationFeedback);
    ["dhPrime", "dhGenerator", "dhAlicePrivate", "dhBobPrivate"].forEach(clearFieldState);

    if (!isPrime(dhPrime?.value)) {
      setFieldError("dhPrime", "p must be a prime number.");
      showPanelValidation("Diffie–Hellman requires p to be prime. Try p = 23.", "error", dhValidationFeedback);
      return false;
    }

    if (!isIntegerString(dhGenerator?.value) || Number(dhGenerator.value) <= 1) {
      setFieldError("dhGenerator", "g must be an integer greater than 1.");
      showPanelValidation("Diffie–Hellman requires g to be an integer greater than 1.", "error", dhValidationFeedback);
      return false;
    }

    if (!isIntegerString(dhAlicePrivate?.value) || Number(dhAlicePrivate.value) <= 0) {
      setFieldError("dhAlicePrivate", "a must be a positive integer.");
      showPanelValidation("Alice private value a must be a positive integer.", "error", dhValidationFeedback);
      return false;
    }

    if (!isIntegerString(dhBobPrivate?.value) || Number(dhBobPrivate.value) <= 0) {
      setFieldError("dhBobPrivate", "b must be a positive integer.");
      showPanelValidation("Bob private value b must be a positive integer.", "error", dhValidationFeedback);
      return false;
    }

    ["dhPrime", "dhGenerator", "dhAlicePrivate", "dhBobPrivate"].forEach(markFieldValid);
    clearPanelValidation(dhValidationFeedback);
    return true;
  }

  function renderMathForAlgorithm(algo) {
    const tex = FORMULA_TEX[algo];
    if (!tex || !encryptionFormula || !decryptionFormula) return;

    encryptionFormula.innerHTML = tex.enc;
    decryptionFormula.innerHTML = tex.dec;

    if (formulaVariables && !formulaVariables.querySelector(".math-inline-note")) {
      const note = document.createElement("div");
      note.className = "math-inline-note";
      note.textContent = "Rendered in mathematical notation for clearer cryptographic interpretation.";
      formulaVariables.appendChild(note);
    }

    typesetMath();
  }

  function typesetMath() {
    if (window.MathJax?.typesetPromise) {
      window.MathJax.typesetPromise().catch(() => {});
    }
  }

  function refreshAllEnhancements() {
    const algo = algorithmSelect?.value || "caesar";
    renderInlineHints();
    renderMathForAlgorithm(algo);
    clearPanelValidation(validationFeedback);
  }

  function bindValidationEvents() {
    encryptBtn?.addEventListener("click", (e) => {
      const result = validateCurrentSelection("encrypt");
      if (!result.valid) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
    }, true);

    decryptBtn?.addEventListener("click", (e) => {
      const result = validateCurrentSelection("decrypt");
      if (!result.valid) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
    }, true);

    Object.keys(FIELD_HINTS).forEach(fieldId => {
      const field = document.getElementById(fieldId);
      if (!field) return;

      field.addEventListener("input", () => {
        clearFieldState(fieldId);
        if (fieldId === "inputText") clearPanelValidation(validationFeedback);
        if (fieldId.startsWith("dh")) clearPanelValidation(dhValidationFeedback);
      });
    });

    dhGenerateBtn?.addEventListener("click", () => {
      clearPanelValidation(dhValidationFeedback);
      ["dhPrime", "dhGenerator", "dhAlicePrivate", "dhBobPrivate"].forEach(clearFieldState);
    }, true);

    dhStartBtn?.addEventListener("click", (e) => {
      if (!validateDH()) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
    }, true);

    dhNextBtn?.addEventListener("click", (e) => {
      if (!validateDH()) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
    }, true);

    generateKeysBtn?.addEventListener("click", () => {
      clearAllFieldStates();
      clearPanelValidation(validationFeedback);
    }, true);

    useOutputAsInputBtn?.addEventListener("click", () => {
      clearPanelValidation(validationFeedback);
    }, true);
  }

  function bindSelectionEvents() {
    algorithmSelect?.addEventListener("change", refreshAllEnhancements);

    algorithmCards.forEach(card => {
      card.addEventListener("click", () => {
        setTimeout(refreshAllEnhancements, 0);
      });
    });

    document.addEventListener("icl:algorithm-changed", () => {
      setTimeout(refreshAllEnhancements, 0);
    });

    document.addEventListener("icl:workspace-cleared", () => {
      clearAllFieldStates();
      clearPanelValidation(validationFeedback);
    });
  }

  function patchVisualizationHook() {
    if (!window.CryptoVisuals?.loadProcess || window.CryptoVisuals.__uxMathPatched) return;

    const originalLoad = window.CryptoVisuals.loadProcess.bind(window.CryptoVisuals);

    window.CryptoVisuals.loadProcess = function(process, options) {
      const result = originalLoad(process, options);
      clearPanelValidation(validationFeedback);
      return result;
    };

    window.CryptoVisuals.__uxMathPatched = true;
  }

  function init() {
    attachAllTooltips();
    renderInlineHints();
    bindValidationEvents();
    bindSelectionEvents();
    patchVisualizationHook();

    setTimeout(() => {
      const algo = algorithmSelect?.value || "caesar";
      renderMathForAlgorithm(algo);
    }, 120);
  }

  init();

  document.addEventListener("click", (e) => {
    if (!e.target.closest(".field-tip-btn")) {
      hideTooltip();
    }
  });
})();