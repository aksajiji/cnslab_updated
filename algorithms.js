/* =========================================================
   Interactive Cryptography Lab
   Final Integrated algorithms.js

   Notes:
   - Classical algorithms are implemented directly for education.
   - AES uses Web Crypto for practical browser encryption.
   - DES / 3DES, RSA, ElGamal, ECC are educational demos.
   ========================================================= */

(() => {
  const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  /* =========================================================
     General Utilities
     ========================================================= */
  const Utils = {
    mod(n, m) {
      return ((n % m) + m) % m;
    },

    gcd(a, b) {
      a = Math.abs(a);
      b = Math.abs(b);
      while (b !== 0) [a, b] = [b, a % b];
      return a;
    },

    modInverse(a, m) {
      a = Utils.mod(a, m);
      for (let x = 1; x < m; x++) {
        if ((a * x) % m === 1) return x;
      }
      return null;
    },

    egcdBig(a, b) {
      if (b === 0n) return [a, 1n, 0n];
      const [g, x1, y1] = Utils.egcdBig(b, a % b);
      return [g, y1, x1 - (a / b) * y1];
    },

    modBig(n, m) {
      return ((n % m) + m) % m;
    },

    modInverseBig(a, m) {
      a = Utils.modBig(a, m);
      const [g, x] = Utils.egcdBig(a, m);
      if (g !== 1n) return null;
      return Utils.modBig(x, m);
    },

    modPow(base, exp, modn) {
      base = Utils.modBig(base, modn);
      let result = 1n;
      while (exp > 0n) {
        if (exp & 1n) result = (result * base) % modn;
        base = (base * base) % modn;
        exp >>= 1n;
      }
      return result;
    },

    isLetter(ch) {
      return /^[A-Za-z]$/.test(ch);
    },

    cleanLetters(text) {
      return text.toUpperCase().replace(/[^A-Z]/g, "");
    },

    charToIndex(ch) {
      return ch.toUpperCase().charCodeAt(0) - 65;
    },

    indexToChar(i, preserveLower = false) {
      const c = ALPHABET[Utils.mod(i, 26)];
      return preserveLower ? c.toLowerCase() : c;
    },

    sanitizeKeyword(key) {
      return (key || "").toUpperCase().replace(/[^A-Z]/g, "");
    },

    uniqueLetters(str) {
      const seen = new Set();
      let out = "";
      for (const ch of Utils.sanitizeKeyword(str)) {
        if (!seen.has(ch)) {
          seen.add(ch);
          out += ch;
        }
      }
      return out;
    },

    bytesToHex(bytes) {
      return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
    },

    hexToBytes(hex) {
      const clean = (hex || "").replace(/\s+/g, "");
      if (!clean || clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) {
        throw new Error("Invalid hex input.");
      }
      const bytes = new Uint8Array(clean.length / 2);
      for (let i = 0; i < clean.length; i += 2) {
        bytes[i / 2] = parseInt(clean.slice(i, i + 2), 16);
      }
      return bytes;
    },

    bytesToBase64(bytes) {
      let binary = "";
      bytes.forEach(b => binary += String.fromCharCode(b));
      return btoa(binary);
    },

    base64ToBytes(base64) {
      const binary = atob(base64);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
      }
      return bytes;
    },

    padPKCS7(bytes, blockSize) {
      const remainder = bytes.length % blockSize;
      const padLen = remainder === 0 ? blockSize : blockSize - remainder;
      const out = new Uint8Array(bytes.length + padLen);
      out.set(bytes);
      out.fill(padLen, bytes.length);
      return out;
    },

    unpadPKCS7(bytes, blockSize) {
      if (!bytes.length) return bytes;
      const padLen = bytes[bytes.length - 1];
      if (padLen < 1 || padLen > blockSize) return bytes;
      for (let i = bytes.length - padLen; i < bytes.length; i++) {
        if (bytes[i] !== padLen) return bytes;
      }
      return bytes.slice(0, bytes.length - padLen);
    },

    randomInt(min, max) {
      min = Math.ceil(min);
      max = Math.floor(max);
      if (max <= min) return min;
      const range = max - min + 1;
      if (window.crypto?.getRandomValues) {
        const arr = new Uint32Array(1);
        window.crypto.getRandomValues(arr);
        return min + (arr[0] % range);
      }
      return min + Math.floor(Math.random() * range);
    },

    randomBigInt(min, max) {
      const minNum = Number(min);
      const maxNum = Number(max);
      return BigInt(Utils.randomInt(minNum, maxNum));
    },

    stableSortKeyIndices(keyword) {
      return keyword
        .split("")
        .map((ch, idx) => ({ ch, idx }))
        .sort((a, b) => a.ch.localeCompare(b.ch) || a.idx - b.idx);
    },

    chunk(str, size) {
      const arr = [];
      for (let i = 0; i < str.length; i += size) arr.push(str.slice(i, i + size));
      return arr;
    },

    normalizeSpaces(text) {
      return text.replace(/\r\n/g, "\n");
    }
  };

  /* =========================================================
     Matrix Utilities for Hill Cipher
     Supports 2x2 and 3x3 matrices
     ========================================================= */
  const MatrixUtils = {
    parseMatrixKey(input) {
      const rows = (input || "")
        .split(";")
        .map(r => r.trim())
        .filter(Boolean)
        .map(r => r.split(/[\s,]+/).map(Number));

      if (!rows.length) throw new Error("Hill cipher requires a matrix key.");

      const n = rows.length;
      if (!rows.every(r => r.length === n)) {
        throw new Error("Hill cipher key must be a square matrix such as '3 3; 2 5' or '6 24 1; 13 16 10; 20 17 15'.");
      }

      if (rows.some(r => r.some(Number.isNaN))) {
        throw new Error("Hill cipher matrix contains invalid numbers.");
      }

      if (n !== 2 && n !== 3) {
        throw new Error("This lab supports 2×2 or 3×3 Hill cipher matrices.");
      }

      return rows;
    },

    determinant(matrix) {
      const n = matrix.length;
      if (n === 1) return matrix[0][0];
      if (n === 2) {
        return matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0];
      }

      let det = 0;
      for (let col = 0; col < n; col++) {
        det += ((col % 2 === 0 ? 1 : -1) * matrix[0][col] * MatrixUtils.determinant(MatrixUtils.minor(matrix, 0, col)));
      }
      return det;
    },

    minor(matrix, rowToRemove, colToRemove) {
      return matrix
        .filter((_, r) => r !== rowToRemove)
        .map(row => row.filter((_, c) => c !== colToRemove));
    },

    adjugate(matrix) {
      const n = matrix.length;
      const cofactors = Array.from({ length: n }, () => Array(n).fill(0));

      for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
          const sign = ((r + c) % 2 === 0) ? 1 : -1;
          cofactors[r][c] = sign * MatrixUtils.determinant(MatrixUtils.minor(matrix, r, c));
        }
      }

      return cofactors[0].map((_, c) => cofactors.map(row => row[c]));
    },

    inverseMod26(matrix) {
      const det = Utils.mod(MatrixUtils.determinant(matrix), 26);
      const invDet = Utils.modInverse(det, 26);
      if (invDet === null) {
        throw new Error("Hill cipher matrix is not invertible modulo 26. Choose another matrix key.");
      }
      const adj = MatrixUtils.adjugate(matrix);
      const inv = adj.map(row => row.map(v => Utils.mod(v * invDet, 26)));
      return { inv, det, invDet };
    },

    multiplyVector(matrix, vector) {
      return matrix.map(row =>
        Utils.mod(row.reduce((sum, v, i) => sum + v * vector[i], 0), 26)
      );
    }
  };

  /* =========================================================
     Caesar Cipher
     ========================================================= */
  function caesarCipher(text, shift, mode = "encrypt") {
    const k = Number(shift);
    if (Number.isNaN(k)) throw new Error("Caesar cipher requires a numeric shift.");

    const actualShift = mode === "encrypt" ? k : -k;
    let result = "";

    const lettersIn = [];
    const lettersOut = [];
    const shiftRow = [];

    for (const ch of text) {
      if (Utils.isLetter(ch)) {
        const idx = Utils.charToIndex(ch);
        const mapped = ALPHABET[Utils.mod(idx + actualShift, 26)];
        const finalChar = ch === ch.toLowerCase() ? mapped.toLowerCase() : mapped;

        result += finalChar;
        lettersIn.push(ch.toUpperCase());
        lettersOut.push(mapped);
        shiftRow.push(mode === "encrypt" ? `+${k}` : `-${k}`);
      } else {
        result += ch;
      }
    }

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "caesar",
        mode,
        keySummary: `Shift = ${k}`
      },
      steps: [
        {
          title: "Shift rule",
          body: `Each alphabetic letter is shifted ${Math.abs(k)} position(s) ${mode === "encrypt" ? "forward" : "backward"} modulo 26.`
        },
        {
          title: "Letter mapping",
          body: "Each letter is transformed independently using the Caesar shift.",
          mappings: lettersIn.map((ch, i) => `${ch} → ${lettersOut[i]}`)
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "table",
        title: "Caesar Shift Visualization",
        rows: [
          { label: mode === "encrypt" ? "Plaintext" : "Ciphertext", values: lettersIn },
          { label: "Shift", values: shiftRow },
          { label: mode === "encrypt" ? "Ciphertext" : "Plaintext", values: lettersOut }
        ]
      }
    };
  }

  /* =========================================================
     Monoalphabetic Cipher
     ========================================================= */
  function monoalphabeticCipher(text, key, mode = "encrypt") {
    const cleanKey = Utils.sanitizeKeyword(key);
    if (cleanKey.length !== 26) {
      throw new Error("Monoalphabetic cipher requires exactly 26 letters in the substitution alphabet.");
    }
    if (new Set(cleanKey.split("")).size !== 26) {
      throw new Error("Monoalphabetic substitution alphabet must contain 26 unique letters.");
    }

    let result = "";
    const inLetters = [];
    const outLetters = [];
    const mappings = [];

    for (const ch of text) {
      if (Utils.isLetter(ch)) {
        const upper = ch.toUpperCase();
        let mapped;

        if (mode === "encrypt") {
          mapped = cleanKey[Utils.charToIndex(upper)];
        } else {
          const idx = cleanKey.indexOf(upper);
          mapped = ALPHABET[idx];
        }

        result += ch === ch.toLowerCase() ? mapped.toLowerCase() : mapped;
        inLetters.push(upper);
        outLetters.push(mapped);
        mappings.push(`${upper} → ${mapped}`);
      } else {
        result += ch;
      }
    }

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "monoalphabetic",
        mode,
        keySummary: `Alphabet = ${cleanKey}`
      },
      steps: [
        {
          title: "Substitution alphabet",
          body: `Using the fixed substitution alphabet:\n${cleanKey}`
        },
        {
          title: "Character substitutions",
          body: "Each letter is replaced using the same fixed substitution for the entire message.",
          mappings
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "table",
        title: "Monoalphabetic Mapping",
        rows: [
          { label: mode === "encrypt" ? "Input" : "Cipher", values: inLetters },
          { label: "Mapping", values: inLetters.map(() => "→") },
          { label: mode === "encrypt" ? "Cipher" : "Plain", values: outLetters }
        ],
        extra: {
          plaintextAlphabet: ALPHABET.split(""),
          cipherAlphabet: cleanKey.split("")
        }
      }
    };
  }

  /* =========================================================
     Affine Cipher
     ========================================================= */
  function affineCipher(text, a, b, mode = "encrypt") {
    a = Number(a);
    b = Number(b);

    if (Number.isNaN(a) || Number.isNaN(b)) {
      throw new Error("Affine cipher requires numeric values for a and b.");
    }

    if (Utils.gcd(a, 26) !== 1) {
      throw new Error("Affine cipher requires gcd(a, 26) = 1. Valid a values include 1,3,5,7,9,11,15,17,19,21,23,25.");
    }

    const invA = Utils.modInverse(a, 26);
    let result = "";

    const tableIn = [];
    const tableOut = [];
    const formulas = [];

    for (const ch of text) {
      if (Utils.isLetter(ch)) {
        const x = Utils.charToIndex(ch);
        let y;

        if (mode === "encrypt") {
          y = Utils.mod(a * x + b, 26);
          formulas.push(`(${a}×${x}+${b}) mod 26 = ${y}`);
        } else {
          y = Utils.mod(invA * (x - b), 26);
          formulas.push(`${invA}×(${x}-${b}) mod 26 = ${y}`);
        }

        const mapped = ALPHABET[y];
        result += ch === ch.toLowerCase() ? mapped.toLowerCase() : mapped;

        tableIn.push(ch.toUpperCase());
        tableOut.push(mapped);
      } else {
        result += ch;
      }
    }

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "affine",
        mode,
        keySummary: `a = ${a}, b = ${b}`
      },
      steps: [
        {
          title: "Affine transformation",
          body: mode === "encrypt"
            ? `Encryption uses E(x) = (${a}x + ${b}) mod 26.`
            : `Decryption uses D(x) = ${invA}(x - ${b}) mod 26, where ${invA} is the modular inverse of ${a}.`
        },
        {
          title: "Per-letter calculations",
          body: "Each alphabetic character is transformed with modular arithmetic.",
          mappings: formulas
        },
        {
          title: "Final result",
          body: result
        }
      ],
        visualization: {
        type: "table",
        title: "Affine Cipher Mapping",
        rows: [
          { label: mode === "encrypt" ? "Input" : "Cipher", values: tableIn },
          { label: "Formula", values: formulas },
          { label: mode === "encrypt" ? "Output" : "Plain", values: tableOut }
        ]
      }
    };
  }

  /* =========================================================
     Playfair Cipher
     ========================================================= */
  function buildPlayfairMatrix(keyword) {
    const mergedKey = Utils.uniqueLetters(Utils.sanitizeKeyword(keyword).replace(/J/g, "I"));
    let sequence = mergedKey;

    for (const ch of ALPHABET) {
      if (ch === "J") continue;
      if (!sequence.includes(ch)) sequence += ch;
    }

    const matrix = [];
    const pos = {};

    for (let i = 0; i < 25; i += 5) {
      const row = sequence.slice(i, i + 5).split("");
      matrix.push(row);
    }

    matrix.forEach((row, r) => {
      row.forEach((ch, c) => {
        pos[ch] = [r, c];
      });
    });

    return { matrix, pos, sequence };
  }

  function preparePlayfairPlaintext(text) {
    const clean = Utils.cleanLetters(text).replace(/J/g, "I");
    const pairs = [];
    let i = 0;

    while (i < clean.length) {
      const a = clean[i];
      const b = clean[i + 1];

      if (!b) {
        pairs.push(a + "X");
        i += 1;
      } else if (a === b) {
        pairs.push(a + "X");
        i += 1;
      } else {
        pairs.push(a + b);
        i += 2;
      }
    }

    return pairs;
  }

  function preparePlayfairCiphertext(text) {
    const clean = Utils.cleanLetters(text).replace(/J/g, "I");
    return Utils.chunk(clean.length % 2 === 0 ? clean : clean + "X", 2);
  }

  function playfairCipher(text, keyword, mode = "encrypt") {
    const key = Utils.sanitizeKeyword(keyword);
    if (!key) throw new Error("Playfair cipher requires a keyword.");

    const { matrix, pos, sequence } = buildPlayfairMatrix(key);
    const pairs = mode === "encrypt" ? preparePlayfairPlaintext(text) : preparePlayfairCiphertext(text);

    const pairDetails = [];
    let result = "";

    for (const pair of pairs) {
      const [a, b] = pair.split("");
      const [r1, c1] = pos[a];
      const [r2, c2] = pos[b];
      let outA, outB, rule;

      if (r1 === r2) {
        rule = "Same row";
        if (mode === "encrypt") {
          outA = matrix[r1][(c1 + 1) % 5];
          outB = matrix[r2][(c2 + 1) % 5];
        } else {
          outA = matrix[r1][Utils.mod(c1 - 1, 5)];
          outB = matrix[r2][Utils.mod(c2 - 1, 5)];
        }
      } else if (c1 === c2) {
        rule = "Same column";
        if (mode === "encrypt") {
          outA = matrix[(r1 + 1) % 5][c1];
          outB = matrix[(r2 + 1) % 5][c2];
        } else {
          outA = matrix[Utils.mod(r1 - 1, 5)][c1];
          outB = matrix[Utils.mod(r2 - 1, 5)][c2];
        }
      } else {
        rule = "Rectangle rule";
        outA = matrix[r1][c2];
        outB = matrix[r2][c1];
      }

      const outputPair = outA + outB;
      result += outputPair;

      pairDetails.push({
        input: pair,
        output: outputPair,
        rule
      });
    }

    return {
      result,
      normalizedInput: mode === "encrypt"
        ? preparePlayfairPlaintext(text).join(" ")
        : preparePlayfairCiphertext(text).join(" "),
      summary: {
        algorithm: "playfair",
        mode,
        keySummary: `Keyword = ${key}`
      },
      steps: [
        {
          title: "5×5 keyword matrix",
          body: `Matrix sequence: ${sequence}`
        },
        {
          title: "Prepared digraphs",
          body: pairs.join(" | ")
        },
        {
          title: "Digraph transformations",
          body: "Each pair is processed using row, column, or rectangle rules.",
          mappings: pairDetails.map(p => `${p.input} → ${p.output} (${p.rule})`)
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "playfair",
        title: "Playfair Matrix and Digraph Rules",
        matrix,
        digraphs: pairDetails
      }
    };
  }

  /* =========================================================
     Vigenère Cipher
     ========================================================= */
  function vigenereCipher(text, keyword, mode = "encrypt") {
    const key = Utils.sanitizeKeyword(keyword);
    if (!key) throw new Error("Vigenère cipher requires a keyword.");

    let result = "";
    let keyIndex = 0;

    const plainRow = [];
    const keyRow = [];
    const shiftRow = [];
    const outRow = [];
    const mappings = [];

    for (const ch of text) {
      if (Utils.isLetter(ch)) {
        const p = Utils.charToIndex(ch);
        const k = Utils.charToIndex(key[keyIndex % key.length]);
        const out = mode === "encrypt" ? Utils.mod(p + k, 26) : Utils.mod(p - k, 26);
        const mapped = ALPHABET[out];

        result += ch === ch.toLowerCase() ? mapped.toLowerCase() : mapped;

        plainRow.push(ch.toUpperCase());
        keyRow.push(key[keyIndex % key.length]);
        shiftRow.push(String(k));
        outRow.push(mapped);

        mappings.push(
          mode === "encrypt"
            ? `${ch.toUpperCase()}(${p}) + ${key[keyIndex % key.length]}(${k}) = ${mapped}(${out})`
            : `${ch.toUpperCase()}(${p}) - ${key[keyIndex % key.length]}(${k}) = ${mapped}(${out})`
        );

        keyIndex++;
      } else {
        result += ch;
      }
    }

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "vigenere",
        mode,
        keySummary: `Keyword = ${key}`
      },
      steps: [
        {
          title: "Repeated keyword",
          body: `Keyword "${key}" is aligned with alphabetic letters only.`
        },
        {
          title: "Position-wise shifts",
          body: "Each position uses a Caesar-like shift determined by the corresponding keyword letter.",
          mappings
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "table",
        title: "Vigenère Alignment Table",
        rows: [
          { label: mode === "encrypt" ? "Plaintext" : "Ciphertext", values: plainRow },
          { label: "Keyword", values: keyRow },
          { label: "Shift", values: shiftRow },
          { label: mode === "encrypt" ? "Ciphertext" : "Plaintext", values: outRow }
        ]
      }
    };
  }

  /* =========================================================
     Hill Cipher
     ========================================================= */
  function hillCipher(text, matrixKey, mode = "encrypt") {
    const keyMatrix = MatrixUtils.parseMatrixKey(matrixKey);
    const n = keyMatrix.length;
    const { inv, det, invDet } = MatrixUtils.inverseMod26(keyMatrix);
    const matrix = mode === "encrypt" ? keyMatrix : inv;

    let clean = Utils.cleanLetters(text);
    while (clean.length % n !== 0) clean += "X";

    const blocks = Utils.chunk(clean, n);
    const resultBlocks = [];
    const blockDetails = [];

    for (const block of blocks) {
      const vector = block.split("").map(Utils.charToIndex);
      const outVector = MatrixUtils.multiplyVector(matrix, vector);
      const outText = outVector.map(v => ALPHABET[v]).join("");

      resultBlocks.push(outText);
      blockDetails.push({
        input: block,
        vector,
        outputVector: outVector,
        output: outText
      });
    }

    const result = resultBlocks.join("");

    return {
      result,
      normalizedInput: clean,
      summary: {
        algorithm: "hill",
        mode,
        keySummary: `Matrix size = ${n}×${n}, det mod 26 = ${det}`
      },
      steps: [
        {
          title: "Matrix key",
          body: `Using a ${n}×${n} matrix.\nDeterminant mod 26 = ${det}\nInverse determinant = ${invDet}`
        },
        {
          title: "Block preparation",
          body: `Plaintext is split into ${n}-letter blocks. Padded normalized text: ${clean}`
        },
        {
          title: "Matrix multiplication",
          body: `Each block vector is multiplied by the ${mode === "encrypt" ? "key matrix" : "inverse matrix"} modulo 26.`,
          mappings: blockDetails.map(b => `${b.input} [${b.vector.join(", ")}] → [${b.outputVector.join(", ")}] → ${b.output}`)
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "hill",
        title: "Hill Cipher Matrix Transformation",
        matrix: keyMatrix,
        inverseMatrix: inv,
        usedMatrix: matrix,
        blockSize: n,
        blocks: blockDetails
      }
    };
  }

  /* =========================================================
     Rail Fence Cipher
     ========================================================= */
  function buildRailFencePattern(length, rails) {
    const pattern = [];
    let row = 0;
    let direction = 1;

    for (let i = 0; i < length; i++) {
      pattern.push(row);
      if (rails > 1) {
        row += direction;
        if (row === rails - 1) direction = -1;
        else if (row === 0) direction = 1;
      }
    }

    return pattern;
  }

  function railFenceEncrypt(text, rails) {
    rails = Number(rails);
    if (Number.isNaN(rails) || rails < 2) {
      throw new Error("Rail Fence cipher requires at least 2 rails.");
    }

    const pattern = buildRailFencePattern(text.length, rails);
    const rows = Array.from({ length: rails }, () => Array(text.length).fill("·"));

    for (let i = 0; i < text.length; i++) {
      rows[pattern[i]][i] = text[i];
    }

    const result = rows.map(row => row.filter(ch => ch !== "·").join("")).join("");

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "railfence",
        mode: "encrypt",
        keySummary: `Rails = ${rails}`
      },
      steps: [
        {
          title: "Zigzag writing",
          body: `The message is written across ${rails} rails in a down-and-up zigzag pattern.`
        },
        {
          title: "Rail contents",
          body: rows.map((row, idx) => `Rail ${idx + 1}: ${row.join(" ")}`).join("\n")
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "railfence",
        title: "Rail Fence Zigzag",
        rails,
        rows: rows.map(r => r.join(" "))
      }
    };
  }

  function railFenceDecrypt(text, rails) {
    rails = Number(rails);
    if (Number.isNaN(rails) || rails < 2) {
      throw new Error("Rail Fence cipher requires at least 2 rails.");
    }

    const pattern = buildRailFencePattern(text.length, rails);
    const counts = Array(rails).fill(0);
    pattern.forEach(r => counts[r]++);

    const rows = Array.from({ length: rails }, () => []);
    let ptr = 0;
    for (let r = 0; r < rails; r++) {
      rows[r] = text.slice(ptr, ptr + counts[r]).split("");
      ptr += counts[r];
    }

    const readPtr = Array(rails).fill(0);
    const visualRows = Array.from({ length: rails }, () => Array(text.length).fill("·"));

    let result = "";
    for (let i = 0; i < text.length; i++) {
      const row = pattern[i];
      const ch = rows[row][readPtr[row]++];
      result += ch;
      visualRows[row][i] = ch;
    }

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "railfence",
        mode: "decrypt",
        keySummary: `Rails = ${rails}`
      },
      steps: [
        {
          title: "Pattern reconstruction",
          body: "The zigzag rail pattern is reconstructed based on the number of rails."
        },
        {
          title: "Rail refill",
          body: counts.map((count, i) => `Rail ${i + 1} length = ${count}`).join("\n")
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "railfence",
        title: "Rail Fence Reconstruction",
        rails,
        rows: visualRows.map(r => r.join(" "))
      }
    };
  }

  /* =========================================================
     Columnar Transposition Cipher
     ========================================================= */
  function columnarEncrypt(text, keyword) {
    const key = Utils.sanitizeKeyword(keyword);
    if (!key) throw new Error("Columnar transposition requires a keyword.");

    const cols = key.length;
    const rowsCount = Math.ceil(text.length / cols);
    const grid = Array.from({ length: rowsCount }, () => Array(cols).fill(""));

    let ptr = 0;
    for (let r = 0; r < rowsCount; r++) {
      for (let c = 0; c < cols; c++) {
        if (ptr < text.length) {
          grid[r][c] = text[ptr++];
        }
      }
    }

    const order = Utils.stableSortKeyIndices(key);
    let result = "";

    for (const item of order) {
      for (let r = 0; r < rowsCount; r++) {
        if (grid[r][item.idx] !== "") result += grid[r][item.idx];
      }
    }

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "columnar",
        mode: "encrypt",
        keySummary: `Keyword = ${key}`
      },
      steps: [
        {
          title: "Grid formation",
          body: `The text is written row by row under the keyword "${key}".`
        },
        {
          title: "Column order",
          body: order.map((item, i) => `${i + 1}. Column ${item.idx + 1} (${item.ch})`).join("\n")
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "columnar",
        title: "Columnar Transposition Grid",
        keyword: key,
        sortedOrder: order.map(item => ({ letter: item.ch, index: item.idx })),
        grid: grid.map(row => row.map(ch => ch || "·"))
      }
    };
  }

  function columnarDecrypt(text, keyword) {
    const key = Utils.sanitizeKeyword(keyword);
    if (!key) throw new Error("Columnar transposition requires a keyword.");

    const cols = key.length;
    const rowsCount = Math.ceil(text.length / cols);
    const baseLen = Math.floor(text.length / cols);
    const extra = text.length % cols;

    const colLengths = Array(cols).fill(baseLen);
    for (let c = 0; c < extra; c++) colLengths[c] += 1;

    const order = Utils.stableSortKeyIndices(key);
    const columns = Array.from({ length: cols }, () => []);
    let ptr = 0;

    for (const item of order) {
      const len = colLengths[item.idx];
      columns[item.idx] = text.slice(ptr, ptr + len).split("");
      ptr += len;
    }

    const grid = Array.from({ length: rowsCount }, () => Array(cols).fill("·"));
    let result = "";

    for (let r = 0; r < rowsCount; r++) {
      for (let c = 0; c < cols; c++) {
        if (columns[c][r] !== undefined) {
          result += columns[c][r];
          grid[r][c] = columns[c][r];
        }
      }
    }

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "columnar",
        mode: "decrypt",
        keySummary: `Keyword = ${key}`
      },
      steps: [
        {
          title: "Column length recovery",
          body: colLengths.map((len, i) => `Column ${i + 1} length = ${len}`).join("\n")
        },
        {
          title: "Original grid reconstruction",
          body: "The ciphertext is distributed into sorted columns and then restored to original column positions."
        },
        {
          title: "Final result",
          body: result
        }
      ],
      visualization: {
        type: "columnar",
        title: "Columnar Decryption Grid",
        keyword: key,
        sortedOrder: order.map(item => ({ letter: item.ch, index: item.idx })),
        grid
      }
    };
  }

  /* =========================================================
     RC4
     ========================================================= */
  function rc4Stream(inputBytes, keyBytes) {
    if (!keyBytes.length) throw new Error("RC4 requires a non-empty key.");

    const S = Array.from({ length: 256 }, (_, i) => i);
    let j = 0;

    // KSA
    for (let i = 0; i < 256; i++) {
      j = (j + S[i] + keyBytes[i % keyBytes.length]) % 256;
      [S[i], S[j]] = [S[j], S[i]];
    }

    // PRGA
    let i = 0;
    j = 0;
    const output = new Uint8Array(inputBytes.length);
    const keystreamPreview = [];

    for (let n = 0; n < inputBytes.length; n++) {
      i = (i + 1) % 256;
      j = (j + S[i]) % 256;
      [S[i], S[j]] = [S[j], S[i]];
      const K = S[(S[i] + S[j]) % 256];
      output[n] = inputBytes[n] ^ K;
      if (n < 16) keystreamPreview.push(K);
    }

    return { output, keystreamPreview };
  }

  function rc4Encrypt(text, key) {
    if (!key) throw new Error("RC4 requires a secret key.");

    const inputBytes = encoder.encode(text);
    const keyBytes = encoder.encode(key);
    const { output, keystreamPreview } = rc4Stream(inputBytes, keyBytes);
    const result = Utils.bytesToHex(output);

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "rc4",
        mode: "encrypt",
        keySummary: `Key length = ${key.length}`
      },
      steps: [
        {
          title: "Key scheduling",
          body: "RC4 initializes a state array and shuffles it using the key."
        },
        {
          title: "Keystream generation",
          body: `First keystream bytes: ${keystreamPreview.join(", ")}`
        },
        {
          title: "XOR encryption",
          body: "Plaintext bytes are XORed with the generated keystream."
        },
        {
          title: "Final ciphertext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "RC4 Stream Process",
        blocks: [
          { label: "Input bytes", value: inputBytes.length.toString() },
          { label: "Key bytes", value: keyBytes.length.toString() },
          { label: "Preview keystream", value: keystreamPreview.join(", ") }
        ]
      }
    };
  }

  function rc4Decrypt(hexCipher, key) {
    if (!key) throw new Error("RC4 requires a secret key.");

    const cipherBytes = Utils.hexToBytes(hexCipher);
    const keyBytes = encoder.encode(key);
    const { output, keystreamPreview } = rc4Stream(cipherBytes, keyBytes);
    const result = decoder.decode(output);

    return {
      result,
      normalizedInput: hexCipher,
      summary: {
        algorithm: "rc4",
        mode: "decrypt",
        keySummary: `Key length = ${key.length}`
      },
      steps: [
        {
          title: "Key scheduling reconstruction",
          body: "Using the same key recreates the same RC4 state and keystream."
        },
        {
          title: "Keystream generation",
          body: `First keystream bytes: ${keystreamPreview.join(", ")}`
        },
        {
          title: "XOR decryption",
          body: "Ciphertext bytes XOR keystream = plaintext."
        },
        {
          title: "Recovered plaintext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "RC4 Stream Reconstruction",
        blocks: [
          { label: "Cipher bytes", value: cipherBytes.length.toString() },
          { label: "Preview keystream", value: keystreamPreview.join(", ") }
        ]
      }
    };
  }

  /* =========================================================
     Educational Feistel Cipher for DES / 3DES Demo
     ========================================================= */
  function rotl32(x, n) {
    return ((x << n) | (x >>> (32 - n))) >>> 0;
  }

  function bytesToU32Pair(block) {
    const view = new DataView(block.buffer, block.byteOffset, block.byteLength);
    return [view.getUint32(0, false), view.getUint32(4, false)];
  }

  function u32PairToBytes(l, r) {
    const arr = new Uint8Array(8);
    const view = new DataView(arr.buffer);
    view.setUint32(0, l >>> 0, false);
    view.setUint32(4, r >>> 0, false);
    return arr;
  }

  function deriveFeistelSubkeys(keyText, rounds = 16) {
    const bytes = encoder.encode((keyText || "").padEnd(8, "#").slice(0, 8));
    let seed = 0;

    for (let i = 0; i < bytes.length; i++) {
      seed = ((seed << 5) - seed + bytes[i]) >>> 0;
    }

    const keys = [];
    for (let r = 0; r < rounds; r++) {
      seed = (Math.imul(seed, 1664525) + 1013904223 + r) >>> 0;
      keys.push(seed >>> 0);
    }

    return keys;
  }

  function feistelF(r, k) {
    return (rotl32((r ^ k) >>> 0, 5) + rotl32(k, 1) + 0x9e3779b9) >>> 0;
  }

  function feistelBlock(block, subkeys, decrypt = false) {
    let [l, r] = bytesToU32Pair(block);
    const keys = decrypt ? [...subkeys].reverse() : subkeys;
    const roundPreview = [];

    for (let round = 0; round < keys.length; round++) {
      const newL = r;
      const newR = (l ^ feistelF(r, keys[round])) >>> 0;
      l = newL;
      r = newR;

      if (round < 4) {
        roundPreview.push(`Round ${round + 1}: L=${l.toString(16).padStart(8, "0")} R=${r.toString(16).padStart(8, "0")}`);
      }
    }

    return {
      block: u32PairToBytes(r, l),
      roundPreview
    };
  }

  function feistelTransform(bytes, keyText, decrypt = false) {
    const blockSize = 8;
    const input = decrypt ? bytes : Utils.padPKCS7(bytes, blockSize);

    if (input.length % blockSize !== 0) {
      throw new Error("Educational DES block processing error.");
    }

    const subkeys = deriveFeistelSubkeys(keyText, 16);
    const out = [];
    let preview = [];

    for (let i = 0; i < input.length; i += blockSize) {
      const block = input.slice(i, i + blockSize);
      const { block: transformed, roundPreview } = feistelBlock(block, subkeys, decrypt);
      out.push(...transformed);
      if (i === 0) preview = roundPreview;
    }

    let resultBytes = new Uint8Array(out);
    if (decrypt) resultBytes = Utils.unpadPKCS7(resultBytes, blockSize);

    return { resultBytes, preview };
  }

  function desEncrypt(text, key) {
    if (!key) throw new Error("DES demo requires a secret key.");

    const bytes = encoder.encode(text);
    const { resultBytes, preview } = feistelTransform(bytes, key, false);

    return {
      result: Utils.bytesToHex(resultBytes),
      normalizedInput: text,
      summary: {
        algorithm: "des",
        mode: "encrypt",
        keySummary: `Educational DES-style key length = ${key.length}`
      },
      steps: [
        {
          title: "Educational DES-style process",
          body: "The message is padded to 8-byte blocks and passed through a 16-round Feistel structure."
        },
        {
          title: "First-block round preview",
          body: preview.join("\n")
        },
        {
          title: "Final ciphertext",
          body: Utils.bytesToHex(resultBytes)
        }
      ],
      visualization: {
        type: "generic",
        title: "DES Educational Feistel Demo",
        blocks: [
          { label: "Block size", value: "8 bytes" },
          { label: "Rounds", value: "16" },
          { label: "First block preview", value: preview.join(" | ") }
        ]
      }
    };
  }

  function desDecrypt(hexCipher, key) {
    if (!key) throw new Error("DES demo requires a secret key.");

    const bytes = Utils.hexToBytes(hexCipher);
    const { resultBytes, preview } = feistelTransform(bytes, key, true);
    const result = decoder.decode(resultBytes);

    return {
      result,
      normalizedInput: hexCipher,
      summary: {
        algorithm: "des",
        mode: "decrypt",
        keySummary: `Educational DES-style key length = ${key.length}`
      },
      steps: [
        {
          title: "Educational Feistel reversal",
          body: "The same Feistel network is applied with round keys in reverse order."
        },
        {
          title: "First-block reverse preview",
          body: preview.join("\n")
        },
        {
          title: "Recovered plaintext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "DES Educational Reversal",
        blocks: [
          { label: "Cipher bytes", value: bytes.length.toString() },
          { label: "Rounds", value: "16" }
        ]
      }
    };
  }

  function tripleDesEncrypt(text, key) {
    if (!key) throw new Error("3DES demo requires a secret key.");

    const k1 = (key.slice(0, 8) || key).padEnd(8, "#");
    const k2 = (key.slice(8, 16) || (key + "2")).padEnd(8, "#").slice(0, 8);
    const k3 = (key.slice(16, 24) || (key + "3")).padEnd(8, "#").slice(0, 8);

    const s1 = feistelTransform(encoder.encode(text), k1, false).resultBytes;
    const s2 = feistelTransform(s1, k2, true).resultBytes;
    const s3 = feistelTransform(s2, k3, false).resultBytes;
    const result = Utils.bytesToHex(s3);

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "3des",
        mode: "encrypt",
        keySummary: `3DES-style keys derived from input`
      },
      steps: [
        {
          title: "Triple-stage EDE flow",
          body: `Applied educational Encrypt → Decrypt → Encrypt stages with K1="${k1}", K2="${k2}", K3="${k3}".`
        },
        {
          title: "Final ciphertext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "3DES Educational Flow",
        blocks: [
          { label: "Stage 1", value: "Encrypt with K1" },
          { label: "Stage 2", value: "Decrypt with K2" },
          { label: "Stage 3", value: "Encrypt with K3" }
        ]
      }
    };
  }

  function tripleDesDecrypt(hexCipher, key) {
    if (!key) throw new Error("3DES demo requires a secret key.");

    const k1 = (key.slice(0, 8) || key).padEnd(8, "#");
    const k2 = (key.slice(8, 16) || (key + "2")).padEnd(8, "#").slice(0, 8);
    const k3 = (key.slice(16, 24) || (key + "3")).padEnd(8, "#").slice(0, 8);

    const input = Utils.hexToBytes(hexCipher);
    const s1 = feistelTransform(input, k3, true).resultBytes;
    const s2 = feistelTransform(s1, k2, false).resultBytes;
    const s3 = feistelTransform(s2, k1, true).resultBytes;
    const result = decoder.decode(s3);

    return {
      result,
      normalizedInput: hexCipher,
      summary: {
        algorithm: "3des",
        mode: "decrypt",
        keySummary: `3DES-style keys derived from input`
      },
      steps: [
        {
          title: "Triple-stage reversal",
          body: "Reversed the three educational DES-style stages."
        },
        {
          title: "Recovered plaintext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "3DES Educational Reversal",
        blocks: [
          { label: "Stage 1", value: "Decrypt with K3" },
          { label: "Stage 2", value: "Encrypt with K2" },
          { label: "Stage 3", value: "Decrypt with K1" }
        ]
      }
    };
  }

  /* =========================================================
     AES (Web Crypto)
     ========================================================= */
  async function deriveAesKey(secret) {
    if (!secret) throw new Error("AES requires a secret key.");
    if (!window.crypto?.subtle) {
      throw new Error("Web Crypto API is unavailable. Use a modern browser on HTTPS or localhost.");
    }

    const hash = await crypto.subtle.digest("SHA-256", encoder.encode(secret));
    return crypto.subtle.importKey(
      "raw",
      hash,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function aesEncrypt(text, secret) {
    const key = await deriveAesKey(secret);
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const cipherBuffer = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      encoder.encode(text)
    );

    const cipherBytes = new Uint8Array(cipherBuffer);
    const result = `${Utils.bytesToBase64(iv)}:${Utils.bytesToBase64(cipherBytes)}`;

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "aes",
        mode: "encrypt",
        keySummary: `Password length = ${secret.length}`
      },
      steps: [
        {
          title: "Key derivation",
          body: "The user secret is hashed to derive a browser-side AES key."
        },
        {
          title: "IV generation",
          body: `A random 12-byte IV was generated: ${Utils.bytesToBase64(iv)}`
        },
        {
          title: "AES-GCM encryption",
          body: "The plaintext is encrypted using AES-GCM for confidentiality and integrity."
        },
        {
          title: "Final output",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "AES-GCM Flow",
        blocks: [
          { label: "Mode", value: "AES-GCM" },
          { label: "IV length", value: "12 bytes" },
          { label: "Output format", value: "Base64(IV):Base64(Ciphertext)" }
        ]
      }
    };
  }

  async function aesDecrypt(payload, secret) {
    const key = await deriveAesKey(secret);
    const parts = payload.split(":");

    if (parts.length !== 2) {
      throw new Error("AES ciphertext must be in the format Base64IV:Base64Ciphertext");
    }

    const iv = Utils.base64ToBytes(parts[0].trim());
    const cipherBytes = Utils.base64ToBytes(parts[1].trim());

    const plainBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      cipherBytes
    );

    const result = decoder.decode(plainBuffer);

    return {
      result,
      normalizedInput: payload,
      summary: {
        algorithm: "aes",
        mode: "decrypt",
        keySummary: `Password length = ${secret.length}`
      },
      steps: [
        {
          title: "Payload parsing",
          body: `Parsed IV of ${iv.length} bytes and ciphertext of ${cipherBytes.length} bytes.`
        },
        {
          title: "AES-GCM decryption",
          body: "The browser reconstructs the AES key and performs authenticated decryption."
        },
        {
          title: "Recovered plaintext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "AES-GCM Recovery",
        blocks: [
          { label: "IV length", value: `${iv.length} bytes` },
          { label: "Ciphertext bytes", value: `${cipherBytes.length}` }
        ]
      }
    };
  }

  /* =========================================================
     RSA Educational Demo
     ========================================================= */
  function parseRSAKey(keyText, label) {
    const parts = (keyText || "").split(",").map(v => v.trim()).filter(Boolean);
    if (parts.length !== 2) {
      throw new Error(`${label} must be in the form value,n`);
    }
    return {
      a: BigInt(parts[0]),
      n: BigInt(parts[1])
    };
  }

  function rsaEncrypt(text, publicKeyText) {
    const { a: e, n } = parseRSAKey(publicKeyText, "RSA public key");
    if (n <= 255n) {
      throw new Error("RSA modulus n must be greater than 255 for this educational byte-wise demo.");
    }

    const bytes = encoder.encode(text);
    const cipher = Array.from(bytes, b => Utils.modPow(BigInt(b), e, n));
    const result = cipher.map(v => v.toString()).join(" ");

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "rsa",
        mode: "encrypt",
        keySummary: `Public key = (${e}, ${n})`
      },
      steps: [
        {
          title: "Public-key setup",
          body: `Using public exponent e = ${e} and modulus n = ${n}.`
        },
        {
          title: "Byte-wise modular exponentiation",
          body: "Each plaintext byte M is encrypted as C = M^e mod n.",
          mappings: cipher.slice(0, 12).map((c, i) => `${bytes[i]}^${e} mod ${n} = ${c}`)
        },
        {
          title: "Final ciphertext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "RSA Public-Key Demo",
        blocks: [
          { label: "Public exponent", value: e.toString() },
          { label: "Modulus", value: n.toString() },
          { label: "Cipher blocks", value: cipher.length.toString() }
        ]
      }
    };
  }

  function rsaDecrypt(text, privateKeyText) {
    const { a: d, n } = parseRSAKey(privateKeyText, "RSA private key");
    const cipherBlocks = (text || "").trim().split(/[\s,]+/).filter(Boolean).map(v => BigInt(v));

    if (!cipherBlocks.length) {
      throw new Error("RSA ciphertext is empty.");
    }

    const bytes = cipherBlocks.map(c => Number(Utils.modPow(c, d, n)));
    const result = decoder.decode(new Uint8Array(bytes));

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "rsa",
        mode: "decrypt",
        keySummary: `Private key = (${d}, ${n})`
      },
      steps: [
        {
          title: "Private-key recovery",
          body: `Using private exponent d = ${d} and modulus n = ${n}.`
        },
        {
          title: "Byte-wise modular exponentiation",
          body: "Each ciphertext block C is decrypted as M = C^d mod n.",
          mappings: cipherBlocks.slice(0, 12).map((c, i) => `${c}^${d} mod ${n} = ${bytes[i]}`)
        },
        {
          title: "Recovered plaintext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "RSA Private-Key Recovery",
        blocks: [
          { label: "Private exponent", value: d.toString() },
          { label: "Recovered bytes", value: bytes.length.toString() }
        ]
      }
    };
  }

  /* =========================================================
     ElGamal Educational Demo
     ========================================================= */
  function parseElGamalYField(text) {
    const parts = (text || "").split(/[|,]/).map(v => v.trim()).filter(Boolean);
    return {
      y: parts[0] ? BigInt(parts[0]) : null,
      x: parts[1] ? BigInt(parts[1]) : null
    };
  }

  function elgamalEncrypt(text, pText, gText, yFieldText) {
    const p = BigInt((pText || "").trim());
    const g = BigInt((gText || "").trim());
    const { y } = parseElGamalYField(yFieldText);

    if (!p || !g || !y) {
      throw new Error("ElGamal encryption requires p, g, and public y.");
    }

    if (p <= 257n) {
      throw new Error("For this educational byte-wise demo, choose p > 257.");
    }

    const k = Utils.randomBigInt(2n, p - 2n);
    const c1 = Utils.modPow(g, k, p);
    const shared = Utils.modPow(y, k, p);

    const bytes = encoder.encode(text);
    const c2 = Array.from(bytes, b => Utils.modBig(BigInt(b) * shared, p));
    const result = `c1=${c1};data=${c2.map(v => v.toString()).join(",")}`;

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "elgamal",
        mode: "encrypt",
        keySummary: `p = ${p}, g = ${g}, y = ${y}`
      },
      steps: [
        {
          title: "Public parameters",
          body: `Using p = ${p}, g = ${g}, y = ${y}.`
        },
        {
          title: "Ephemeral randomness",
          body: `Selected random k = ${k}. Then c1 = g^k mod p = ${c1} and shared factor = y^k mod p = ${shared}.`
        },
        {
          title: "Byte-wise field masking",
          body: "Each plaintext byte m is transformed into c2 = m · shared mod p."
        },
        {
          title: "Final ciphertext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "ElGamal Public-Key Demo",
        blocks: [
          { label: "c1", value: c1.toString() },
          { label: "Shared factor", value: shared.toString() },
          { label: "Byte blocks", value: c2.length.toString() }
        ]
      }
    };
  }

  function elgamalDecrypt(ciphertext, pText, gText, yFieldText) {
    const p = BigInt((pText || "").trim());
    const { x } = parseElGamalYField(yFieldText);

    if (!x) {
      throw new Error("For ElGamal decryption, provide y,x so the private x is available.");
    }

    const c1Match = ciphertext.match(/c1\s*=\s*([0-9]+)/i);
    const dataMatch = ciphertext.match(/data\s*=\s*([0-9,\s]+)/i);

    if (!c1Match || !dataMatch) {
      throw new Error("ElGamal ciphertext must look like c1=...;data=1,2,3");
    }

    const c1 = BigInt(c1Match[1]);
    const data = dataMatch[1].split(",").map(v => BigInt(v.trim())).filter(v => v >= 0n);
    const shared = Utils.modPow(c1, x, p);
    const invShared = Utils.modInverseBig(shared, p);

    if (invShared === null) {
      throw new Error("ElGamal shared factor is not invertible modulo p.");
    }

    const bytes = data.map(v => Number(Utils.modBig(v * invShared, p)));
    const result = decoder.decode(new Uint8Array(bytes));

    return {
      result,
      normalizedInput: ciphertext,
      summary: {
        algorithm: "elgamal",
        mode: "decrypt",
        keySummary: `p = ${p}, x = ${x}`
      },
      steps: [
        {
          title: "Shared factor reconstruction",
          body: `Computed shared = c1^x mod p = ${shared}.`
        },
        {
          title: "Field inversion",
          body: `Computed shared inverse = ${invShared}. Each byte is recovered by c2 · shared⁻¹ mod p.`
        },
        {
          title: "Recovered plaintext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "ElGamal Recovery",
        blocks: [
          { label: "Shared factor", value: shared.toString() },
          { label: "Inverse factor", value: invShared.toString() }
        ]
      }
    };
  }

  /* =========================================================
     ECC Educational Demo
     ========================================================= */
  function parsePoint(str) {
    const m = (str || "").match(/(-?\d+)\s*,\s*(-?\d+)/);
    if (!m) return null;
    return { x: BigInt(m[1]), y: BigInt(m[2]) };
  }

  function parseECCParams(paramsText) {
    const map = {};
    (paramsText || "").split(";").forEach(part => {
      const [k, v] = part.split("=").map(s => s?.trim());
      if (!k || !v) return;
      map[k.toLowerCase()] = v;
    });

    return {
      p: map.p ? BigInt(map.p) : null,
      a: map.a ? BigInt(map.a) : null,
      b: map.b ? BigInt(map.b) : null,
      G: map.g ? parsePoint(map.g) : null,
      Q: map.q ? parsePoint(map.q) : null,
      d: map.d ? BigInt(map.d) : null,
      k: map.k ? BigInt(map.k) : null
    };
  }

  function pointOnCurve(P, a, b, p) {
    if (!P) return true;
    const left = Utils.modBig(P.y * P.y, p);
    const right = Utils.modBig(P.x * P.x * P.x + a * P.x + b, p);
    return left === right;
  }

  function eccAdd(P, Q, a, p) {
    if (!P) return Q;
    if (!Q) return P;

    if (P.x === Q.x && Utils.modBig(P.y + Q.y, p) === 0n) return null;

    let lambda;
    if (P.x === Q.x && P.y === Q.y) {
      const denom = Utils.modInverseBig(2n * P.y, p);
      if (denom === null) return null;
      lambda = Utils.modBig((3n * P.x * P.x + a) * denom, p);
    } else {
      const denom = Utils.modInverseBig(Q.x - P.x, p);
      if (denom === null) return null;
      lambda = Utils.modBig((Q.y - P.y) * denom, p);
    }

    const x = Utils.modBig(lambda * lambda - P.x - Q.x, p);
    const y = Utils.modBig(lambda * (P.x - x) - P.y, p);
    return { x, y };
  }

  function eccMul(k, P, a, p) {
    let result = null;
    let addend = P;
    let scalar = k;

    while (scalar > 0n) {
      if (scalar & 1n) result = eccAdd(result, addend, a, p);
      addend = eccAdd(addend, addend, a, p);
      scalar >>= 1n;
    }

    return result;
  }

  function eccEncrypt(text, paramsText) {
    const params = parseECCParams(paramsText);

    if (!params.p || params.a === null || params.b === null || !params.G) {
      throw new Error("ECC encryption requires parameters such as p=97; a=2; b=3; G=3,6; Q=80,10");
    }

    if (!pointOnCurve(params.G, params.a, params.b, params.p)) {
      throw new Error("Base point G is not on the provided curve.");
    }

    let Q = params.Q;
    if (!Q && params.d !== null) {
      Q = eccMul(params.d, params.G, params.a, params.p);
    }

    if (!Q) {
      throw new Error("ECC encryption requires public point Q or enough data to derive it.");
    }

    if (!pointOnCurve(Q, params.a, params.b, params.p)) {
      throw new Error("Public point Q is not on the provided curve.");
    }

    const k = params.k !== null ? params.k : Utils.randomBigInt(2n, params.p - 2n);
    const C1 = eccMul(k, params.G, params.a, params.p);
    const shared = eccMul(k, Q, params.a, params.p);

    if (!C1 || !shared) {
      throw new Error("ECC point multiplication failed with the provided parameters.");
    }

    const mask = Number(Utils.modBig(shared.x, 256n));
    const bytes = encoder.encode(text);
    const cipher = new Uint8Array(bytes.length);

    for (let i = 0; i < bytes.length; i++) {
      cipher[i] = bytes[i] ^ mask;
    }

    const result = `C1=(${C1.x},${C1.y});DATA=${Utils.bytesToHex(cipher)}`;

    return {
      result,
      normalizedInput: text,
      summary: {
        algorithm: "ecc",
        mode: "encrypt",
        keySummary: `Toy-curve ECC educational demo`
      },
      steps: [
        {
          title: "Point setup",
          body: `Computed C1 = kG = (${C1.x}, ${C1.y}) using k = ${k}.`
        },
        {
          title: "Shared point",
          body: `Computed shared point S = kQ = (${shared.x}, ${shared.y}).`
        },
        {
          title: "Hybrid masking",
          body: `Derived byte mask = shared.x mod 256 = ${mask}. Plaintext bytes are XORed with this mask.`
        },
        {
          title: "Final ciphertext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "ECC Hybrid Demo",
        blocks: [
          { label: "C1", value: `(${C1.x}, ${C1.y})` },
          { label: "Shared point", value: `(${shared.x}, ${shared.y})` },
          { label: "Mask", value: mask.toString() }
        ]
      }
    };
  }

  function eccDecrypt(ciphertext, paramsText) {
    const params = parseECCParams(paramsText);

    if (!params.p || params.a === null || params.b === null || params.d === null) {
      throw new Error("ECC decryption requires at least p, a, b, and private scalar d.");
    }

    const c1Match = ciphertext.match(/C1\s*=\s*\(\s*(-?\d+)\s*,\s*(-?\d+)\s*\)/i);
    const dataMatch = ciphertext.match(/DATA\s*=\s*([0-9a-fA-F]+)/i);

    if (!c1Match || !dataMatch) {
      throw new Error("ECC ciphertext must look like C1=(x,y);DATA=hex");
    }

    const C1 = { x: BigInt(c1Match[1]), y: BigInt(c1Match[2]) };

    if (!pointOnCurve(C1, params.a, params.b, params.p)) {
      throw new Error("Cipher point C1 is not on the provided curve.");
    }

    const shared = eccMul(params.d, C1, params.a, params.p);
    if (!shared) {
      throw new Error("Failed to derive the ECC shared point from d·C1.");
    }

    const mask = Number(Utils.modBig(shared.x, 256n));
    const cipherBytes = Utils.hexToBytes(dataMatch[1]);
    const plain = new Uint8Array(cipherBytes.length);

    for (let i = 0; i < cipherBytes.length; i++) {
      plain[i] = cipherBytes[i] ^ mask;
    }

    const result = decoder.decode(plain);

    return {
      result,
      normalizedInput: ciphertext,
      summary: {
        algorithm: "ecc",
        mode: "decrypt",
        keySummary: `Private scalar d = ${params.d}`
      },
      steps: [
        {
          title: "Shared point reconstruction",
          body: `Computed S = d·C1 = (${shared.x}, ${shared.y}).`
        },
        {
          title: "Hybrid unmasking",
          body: `Recovered mask = shared.x mod 256 = ${mask}. Cipher bytes are XORed with this mask.`
        },
        {
          title: "Recovered plaintext",
          body: result
        }
      ],
      visualization: {
        type: "generic",
        title: "ECC Hybrid Recovery",
        blocks: [
          { label: "Shared point", value: `(${shared.x}, ${shared.y})` },
          { label: "Mask", value: mask.toString() }
        ]
      }
    };
  }

  /* =========================================================
     Diffie-Hellman Helper
     ========================================================= */
  function diffieHellmanDemo(p, g, a, b) {
    const P = BigInt(p);
    const G = BigInt(g);
    const Apriv = BigInt(a);
    const Bpriv = BigInt(b);

    const Apub = Utils.modPow(G, Apriv, P);
    const Bpub = Utils.modPow(G, Bpriv, P);
    const sharedA = Utils.modPow(Bpub, Apriv, P);
    const sharedB = Utils.modPow(Apub, Bpriv, P);

    return {
      p: P.toString(),
      g: G.toString(),
      a: Apriv.toString(),
      b: Bpriv.toString(),
      A: Apub.toString(),
      B: Bpub.toString(),
      sharedA: sharedA.toString(),
      sharedB: sharedB.toString()
    };
  }

  /* =========================================================
     Dispatcher
     ========================================================= */
  const AlgorithmHandlers = {
    caesar: {
      encrypt: (input, keys) => caesarCipher(input, keys.shift, "encrypt"),
      decrypt: (input, keys) => caesarCipher(input, keys.shift, "decrypt")
    },
    monoalphabetic: {
      encrypt: (input, keys) => monoalphabeticCipher(input, keys.key, "encrypt"),
      decrypt: (input, keys) => monoalphabeticCipher(input, keys.key, "decrypt")
    },
    affine: {
      encrypt: (input, keys) => affineCipher(input, keys.a, keys.b, "encrypt"),
      decrypt: (input, keys) => affineCipher(input, keys.a, keys.b, "decrypt")
    },
    playfair: {
      encrypt: (input, keys) => playfairCipher(input, keys.keyword, "encrypt"),
      decrypt: (input, keys) => playfairCipher(input, keys.keyword, "decrypt")
    },
    vigenere: {
      encrypt: (input, keys) => vigenereCipher(input, keys.keyword, "encrypt"),
      decrypt: (input, keys) => vigenereCipher(input, keys.keyword, "decrypt")
    },
    hill: {
      encrypt: (input, keys) => hillCipher(input, keys.matrixKey, "encrypt"),
      decrypt: (input, keys) => hillCipher(input, keys.matrixKey, "decrypt")
    },
    railfence: {
      encrypt: (input, keys) => railFenceEncrypt(input, keys.rails),
      decrypt: (input, keys) => railFenceDecrypt(input, keys.rails)
    },
    columnar: {
      encrypt: (input, keys) => columnarEncrypt(input, keys.keyword),
      decrypt: (input, keys) => columnarDecrypt(input, keys.keyword)
    },
    des: {
      encrypt: (input, keys) => desEncrypt(input, keys.key),
      decrypt: (input, keys) => desDecrypt(input, keys.key)
    },
    "3des": {
      encrypt: (input, keys) => tripleDesEncrypt(input, keys.key),
      decrypt: (input, keys) => tripleDesDecrypt(input, keys.key)
    },
    aes: {
      encrypt: async (input, keys) => aesEncrypt(input, keys.key),
      decrypt: async (input, keys) => aesDecrypt(input, keys.key)
    },
    rc4: {
      encrypt: (input, keys) => rc4Encrypt(input, keys.key),
      decrypt: (input, keys) => rc4Decrypt(input, keys.key)
    },
    rsa: {
      encrypt: (input, keys) => rsaEncrypt(input, keys.publicKey),
      decrypt: (input, keys) => rsaDecrypt(input, keys.privateKey)
    },
    elgamal: {
      encrypt: (input, keys) => elgamalEncrypt(input, keys.p, keys.g, keys.yField),
      decrypt: (input, keys) => elgamalDecrypt(input, keys.p, keys.g, keys.yField)
    },
    ecc: {
      encrypt: (input, keys) => eccEncrypt(input, keys.params),
      decrypt: (input, keys) => eccDecrypt(input, keys.params)
    }
  };

  async function processAlgorithm(algorithm, mode, input, keys) {
    const handler = AlgorithmHandlers[algorithm];
    if (!handler) throw new Error(`Unsupported algorithm: ${algorithm}`);

    const action = handler[mode];
    if (!action) throw new Error(`Unsupported mode "${mode}" for algorithm "${algorithm}".`);

    const normalizedInput = typeof input === "string"
      ? Utils.normalizeSpaces(input)
      : String(input ?? "");

    return await action(normalizedInput, keys || {});
  }

  /* =========================================================
     Self Tests
     ========================================================= */
  function runSelfTests() {
    const tests = [];

    try {
      const caesar = caesarCipher("HELLO", 3, "encrypt").result;
      tests.push({ name: "Caesar", pass: caesar === "KHOOR", output: caesar });
    } catch (e) {
      tests.push({ name: "Caesar", pass: false, output: e.message });
    }

    try {
      const vig = vigenereCipher("ATTACKATDAWN", "LEMON", "encrypt").result;
      tests.push({ name: "Vigenère", pass: vig === "LXFOPVEFRNHR", output: vig });
    } catch (e) {
      tests.push({ name: "Vigenère", pass: false, output: e.message });
    }

    try {
      const mono = monoalphabeticCipher("ABC", "QWERTYUIOPASDFGHJKLZXCVBNM", "encrypt").result;
      tests.push({ name: "Monoalphabetic", pass: mono === "QWE", output: mono });
    } catch (e) {
      tests.push({ name: "Monoalphabetic", pass: false, output: e.message });
    }

    try {
      const affine = affineCipher("AFFINECIPHER", 5, 8, "encrypt").result;
      tests.push({ name: "Affine", pass: affine === "IHHWVCSWFRCP", output: affine });
    } catch (e) {
      tests.push({ name: "Affine", pass: false, output: e.message });
    }

    try {
      const rail = railFenceEncrypt("WEAREDISCOVEREDFLEEATONCE", 3).result;
      tests.push({ name: "Rail Fence", pass: rail === "WECRLTEERDSOEEFEAOCAIVDEN", output: rail });
    } catch (e) {
      tests.push({ name: "Rail Fence", pass: false, output: e.message });
    }

    return tests;
  }

  /* =========================================================
     Public API
     ========================================================= */
  window.CryptoAlgorithms = {
    ALPHABET,
    utils: Utils,
    matrixUtils: MatrixUtils,
    handlers: AlgorithmHandlers,
    processAlgorithm,
    diffieHellmanDemo,
    runSelfTests,

    // direct access if needed
    caesarCipher,
    monoalphabeticCipher,
    affineCipher,
    playfairCipher,
    vigenereCipher,
    hillCipher,
    railFenceEncrypt,
    railFenceDecrypt,
    columnarEncrypt,
    columnarDecrypt,
    rc4Encrypt,
    rc4Decrypt,
    desEncrypt,
    desDecrypt,
    tripleDesEncrypt,
    tripleDesDecrypt,
    aesEncrypt,
    aesDecrypt,
    rsaEncrypt,
    rsaDecrypt,
    elgamalEncrypt,
    elgamalDecrypt,
    eccEncrypt,
    eccDecrypt
  };
})();