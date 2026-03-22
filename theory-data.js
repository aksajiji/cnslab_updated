/* =========================================================
   Interactive Cryptography Lab
   Final Integrated theory-data.js
   ========================================================= */

window.THEORY_DATA = {
  caesar: {
    title: "Caesar Cipher",
    shortTitle: "Caesar",
    category: "Classical Cryptography",
    type: "Substitution Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "caesar", "shift cipher", "classical", "substitution",
      "mod 26", "brute force", "frequency analysis"
    ],
    preview:
      "A shift-based substitution cipher where every letter is moved by a fixed number of alphabet positions.",
    difficultyLevel: 1,
    difficultyLabel: "Beginner",
    difficultyDescription:
      "One of the simplest starting points for understanding substitution and modular arithmetic.",

    definition:
      "The Caesar cipher is a classical substitution cipher in which each plaintext letter is replaced by another letter found by shifting a fixed number of places through the alphabet.",

    history:
      "It is traditionally associated with Julius Caesar, who reportedly used a simple shift-based method to protect military messages. Although historically important, it is extremely weak by modern standards.",

    encFormula: "E(x) = (x + k) mod 26",
    decFormula: "D(x) = (x - k) mod 26",

    variables: [
      "x = alphabet index of a plaintext letter, where A=0, B=1, ..., Z=25",
      "k = shift value",
      "mod 26 means values wrap around the alphabet"
    ],

    encSteps: [
      "Convert each plaintext letter into a value from 0 to 25.",
      "Add the shift value k.",
      "Reduce the result modulo 26.",
      "Convert the result back into a ciphertext letter."
    ],

    decSteps: [
      "Convert each ciphertext letter into a value from 0 to 25.",
      "Subtract the shift value k.",
      "Reduce modulo 26.",
      "Convert the result back into the original plaintext letter."
    ],

    math:
      "Caesar is a direct application of modular arithmetic over the 26-letter alphabet. Because modulo arithmetic wraps values around, letters near the end of the alphabet continue back to the beginning.",

    example: [
      "Plaintext: HELLO",
      "Shift: 3",
      "H(7) → (7+3) mod 26 = 10 → K",
      "E(4) → (4+3) mod 26 = 7 → H",
      "L(11) → (11+3) mod 26 = 14 → O",
      "Ciphertext: KHOOR",
      "Decryption subtracts 3 from each letter index."
    ],

    advantages: [
      "Very easy to understand and implement.",
      "Excellent for teaching the basic idea of substitution.",
      "Useful for introducing modular arithmetic."
    ],

    limitations: [
      "Only 25 meaningful shift values exist.",
      "Preserves language structure and frequencies.",
      "Offers no real-world confidentiality."
    ],

    securityIssues: [
      "Trivially breakable by brute force.",
      "Highly vulnerable to frequency analysis.",
      "One known plaintext-ciphertext pair can reveal the key."
    ],

    applications:
      "Used today only in education, puzzles, and introductory demonstrations of cryptographic ideas.",

    notes:
      "This is an educational cipher and should never be used to protect sensitive information.",

    securityInfo: {
      keySize: "Very small (25 useful shifts)",
      blockSize: "N/A",
      level: "Very Low",
      status: "Broken / Educational Only",
      note:
        "Caesar offers no meaningful modern security and is useful only for teaching.",
      warningPills: [
        "Brute-force trivial",
        "Frequency-analysis vulnerable",
        "Educational use only"
      ],
      compareNotes:
        "Compared with modern algorithms like AES, Caesar provides effectively no practical security."
    }
  },

  monoalphabetic: {
    title: "Monoalphabetic Cipher",
    shortTitle: "Monoalphabetic",
    category: "Classical Cryptography",
    type: "Substitution Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "monoalphabetic", "substitution alphabet", "permutation",
      "frequency analysis", "classical"
    ],
    preview:
      "A fixed substitution alphabet replaces every plaintext letter with one corresponding ciphertext letter.",
    difficultyLevel: 2,
    difficultyLabel: "Beginner–Intermediate",
    difficultyDescription:
      "Introduces general substitution without restricting the key to a simple shift.",

    definition:
      "A monoalphabetic substitution cipher replaces each plaintext letter with exactly one corresponding ciphertext letter according to a fixed substitution alphabet.",

    history:
      "Monoalphabetic substitution was widely used historically because it has a larger key space than Caesar. However, frequency analysis eventually made it insecure in practice.",

    encFormula: "E(x) = f(x)",
    decFormula: "D(y) = f⁻¹(y)",

    variables: [
      "f = a permutation of the alphabet",
      "f⁻¹ = the inverse permutation used during decryption",
      "Each plaintext letter always maps to the same ciphertext letter"
    ],

    encSteps: [
      "Choose a 26-letter substitution alphabet with no repeated letters.",
      "Replace each plaintext letter using that fixed mapping.",
      "Apply the same substitution consistently throughout the message."
    ],

    decSteps: [
      "Construct the inverse substitution mapping.",
      "Replace each ciphertext letter with its original plaintext letter.",
      "Rebuild the message using reverse substitution."
    ],

    math:
      "This cipher is mathematically a permutation of the alphabet. Encryption applies the permutation, while decryption applies its inverse.",

    example: [
      "Plain alphabet: ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      "Cipher alphabet: QWERTYUIOPASDFGHJKLZXCVBNM",
      "Plaintext: HELLO",
      "H → I, E → T, L → S, O → G",
      "Ciphertext: ITSSG"
    ],

    advantages: [
      "Larger key space than Caesar.",
      "Good introduction to permutations and inverse mappings.",
      "Useful for teaching classical cryptanalysis."
    ],

    limitations: [
      "The substitution remains fixed throughout the message.",
      "Repeated language patterns remain visible.",
      "Still statistically weak."
    ],

    securityIssues: [
      "Highly vulnerable to frequency analysis.",
      "Digraph and trigram analysis reveal patterns.",
      "Longer ciphertext gives attackers more information."
    ],

    applications:
      "Used mainly in education, classical cryptography study, and puzzle design.",

    notes:
      "This cipher appears more complex than Caesar, but it is still insecure because natural language statistics leak through.",

    securityInfo: {
      keySize: "26-letter permutation",
      blockSize: "N/A",
      level: "Low",
      status: "Broken / Historical",
      note:
        "Large key space does not prevent statistical attacks against natural-language ciphertext.",
      warningPills: [
        "Frequency-analysis vulnerable",
        "Pattern leakage",
        "Not secure in practice"
      ],
      compareNotes:
        "It is stronger than Caesar in key count, but still dramatically weaker than any modern cryptographic system."
    }
  },

  affine: {
    title: "Affine Cipher",
    shortTitle: "Affine",
    category: "Classical Cryptography",
    type: "Substitution Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "affine", "linear cipher", "modular arithmetic",
      "inverse modulo", "gcd", "substitution"
    ],
    preview:
      "A linear substitution cipher using multiplication and addition modulo 26.",
    difficultyLevel: 2,
    difficultyLabel: "Intermediate",
    difficultyDescription:
      "Useful for learning modular inverses, valid key constraints, and algebraic encryption rules.",

    definition:
      "The Affine cipher maps each plaintext letter x to ax + b modulo 26. It generalizes the Caesar cipher by adding multiplication before the shift.",

    history:
      "Affine ciphers are often used in educational settings because they introduce modular inverses and show why not every mathematical key is valid.",

    encFormula: "E(x) = (ax + b) mod 26",
    decFormula: "D(x) = a⁻¹(x - b) mod 26",

    variables: [
      "a = multiplicative key and must satisfy gcd(a,26)=1",
      "b = additive shift component",
      "a⁻¹ = modular inverse of a modulo 26"
    ],

    encSteps: [
      "Convert each plaintext letter to its alphabet index x.",
      "Multiply x by a and add b.",
      "Reduce modulo 26.",
      "Convert the result back into a ciphertext letter."
    ],

    decSteps: [
      "Find the modular inverse a⁻¹ of a modulo 26.",
      "Subtract b from the ciphertext value.",
      "Multiply by a⁻¹.",
      "Reduce modulo 26 and convert back to plaintext."
    ],

    math:
      "The Affine cipher is a linear transformation over the ring of integers modulo 26. Decryption only works when a has an inverse modulo 26, which happens exactly when gcd(a,26)=1.",

    example: [
      "Choose a = 5 and b = 8",
      "Encrypt H: x=7 → (5×7 + 8) mod 26 = 43 mod 26 = 17 → R",
      "Encrypt E: x=4 → (5×4 + 8) mod 26 = 28 mod 26 = 2 → C",
      "This is why valid values of a matter."
    ],

    advantages: [
      "More mathematical than Caesar.",
      "Introduces modular inverses and key constraints.",
      "Good bridge to algebraic cryptography."
    ],

    limitations: [
      "Still a monoalphabetic substitution cipher.",
      "Only certain values of a are valid.",
      "Does not hide frequency statistics."
    ],

    securityIssues: [
      "Small practical key space.",
      "Breakable with known plaintext or statistical analysis.",
      "Linear structure simplifies cryptanalysis."
    ],

    applications:
      "Used almost entirely in mathematical cryptography education.",

    notes:
      "Affine is mathematically richer than Caesar, but still cryptographically weak.",

    securityInfo: {
      keySize: "Small valid set of (a,b) pairs",
      blockSize: "N/A",
      level: "Very Low",
      status: "Broken / Educational",
      note:
        "Affine is useful for teaching modular arithmetic, not for secure communication.",
      warningPills: [
        "Linear structure",
        "Small valid key space",
        "Known-plaintext vulnerable"
      ],
      compareNotes:
        "Affine is more educationally interesting than Caesar, but from a security perspective both are obsolete."
    }
  },

  playfair: {
    title: "Playfair Cipher",
    shortTitle: "Playfair",
    category: "Classical Cryptography",
    type: "Digraph Substitution Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "playfair", "digraph", "5x5 matrix", "keyword", "rectangle rule"
    ],
    preview:
      "A classical digraph cipher that encrypts pairs of letters using a keyword matrix.",
    difficultyLevel: 3,
    difficultyLabel: "Intermediate",
    difficultyDescription:
      "A visual and structured cipher that introduces pair-based encryption and matrix rules.",

    definition:
      "The Playfair cipher encrypts pairs of letters using a 5×5 matrix built from a keyword. Instead of substituting single letters, it works on digraphs.",

    history:
      "Invented in the 19th century, Playfair was valued because it was stronger than simple single-letter substitution while still practical to use by hand.",

    encFormula:
      "Use a 5×5 matrix and digraph rules: same row → shift right, same column → shift down, rectangle → swap columns",
    decFormula:
      "Reverse the digraph rules: same row → shift left, same column → shift up, rectangle → swap columns",

    variables: [
      "Keyword = used to build the 5×5 matrix",
      "I and J are commonly merged",
      "Plaintext is processed in pairs of letters"
    ],

    encSteps: [
      "Build a 5×5 keyword matrix.",
      "Prepare plaintext in digraphs, inserting fillers such as X if needed.",
      "If both letters are in the same row, shift right.",
      "If both letters are in the same column, shift down.",
      "Otherwise use the rectangle rule."
    ],

    decSteps: [
      "Split ciphertext into digraphs.",
      "If the letters are in the same row, shift left.",
      "If they are in the same column, shift up.",
      "Otherwise apply the rectangle rule to swap columns."
    ],

    math:
      "Playfair is based on spatial rules inside a key matrix rather than a single arithmetic formula. It is an important example of block-like substitution in classical cryptography.",

    example: [
      "Keyword: MONARCHY",
      "Plaintext: BALLOON",
      "Prepared digraphs may become: BA LX LO ON",
      "Each pair is encrypted by same-row, same-column, or rectangle rules."
    ],

    advantages: [
      "Encrypts letter pairs rather than single letters.",
      "Historically stronger than simple substitution.",
      "Excellent for visual teaching."
    ],

    limitations: [
      "Requires preprocessing and filler insertion.",
      "Can introduce ambiguity during decryption.",
      "Still breakable with digraph analysis."
    ],

    securityIssues: [
      "Digraph frequency analysis remains effective.",
      "Keyword quality strongly affects security.",
      "Not secure against modern computing."
    ],

    applications:
      "Used today mainly in education, historical study, and recreational cryptography.",

    notes:
      "Playfair is a good visual cipher for learning how block-style transformations differ from simple substitution.",

    securityInfo: {
      keySize: "Keyword-based 5×5 matrix",
      blockSize: "2 letters",
      level: "Low",
      status: "Historical / Obsolete",
      note:
        "Playfair was clever for hand encryption but is not secure for modern communication.",
      warningPills: [
        "Digraph statistics leak",
        "Filler-letter artifacts",
        "Historical only"
      ],
      compareNotes:
        "Playfair is more sophisticated than Caesar, but still nowhere near the security of modern block ciphers."
    }
  },

  vigenere: {
    title: "Vigenère Cipher",
    shortTitle: "Vigenère",
    category: "Classical Cryptography",
    type: "Polyalphabetic Substitution Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "vigenere", "keyword", "polyalphabetic", "kasiski",
      "index of coincidence", "repeated key"
    ],
    preview:
      "A keyword-based polyalphabetic cipher where different positions may use different shifts.",
    difficultyLevel: 2,
    difficultyLabel: "Intermediate",
    difficultyDescription:
      "A major classical cipher for understanding repeated keys and position-dependent encryption.",

    definition:
      "The Vigenère cipher is a polyalphabetic substitution cipher in which each plaintext letter is shifted according to a repeating keyword.",

    history:
      "For centuries Vigenère was considered highly secure. Later, classical attacks such as Kasiski examination and index of coincidence analysis revealed weaknesses caused by repeating keywords.",

    encFormula: "E(p_i) = (p_i + k_i) mod 26",
    decFormula: "D(c_i) = (c_i - k_i) mod 26",

    variables: [
      "p_i = ith plaintext letter value",
      "k_i = ith key letter value from the repeated keyword",
      "c_i = ith ciphertext letter value"
    ],

    encSteps: [
      "Write the plaintext.",
      "Repeat the keyword until it aligns with the message.",
      "Convert plaintext and keyword letters to numbers.",
      "Add the corresponding values modulo 26.",
      "Convert the results back into letters."
    ],

    decSteps: [
      "Repeat the keyword under the ciphertext.",
      "Convert the letters to numbers.",
      "Subtract key values modulo 26.",
      "Convert the results back into plaintext."
    ],

    math:
      "Vigenère applies different Caesar-like shifts at different positions. Its weakness comes from the fact that the keyword repeats, creating periodic structure in the ciphertext.",

    example: [
      "Plaintext: ATTACKATDAWN",
      "Keyword: LEMON",
      "Repeated key: LEMONLEMONLE",
      "Ciphertext: LXFOPVEFRNHR"
    ],

    advantages: [
      "Historically stronger than simple substitution.",
      "Introduces the idea of changing substitution alphabets.",
      "Excellent for teaching key streams and repeated-key structure."
    ],

    limitations: [
      "Repeating keywords create detectable patterns.",
      "Short keywords are especially weak.",
      "Not safe for modern secure communication."
    ],

    securityIssues: [
      "Kasiski examination can reveal probable key length.",
      "Index of coincidence reveals repeated-key structure.",
      "Once the period is known, the cipher becomes much easier to break."
    ],

    applications:
      "Used mainly in historical study, education, and classical cryptanalysis exercises.",

    notes:
      "Vigenère is a valuable teaching cipher because it looks much stronger than Caesar but still fails due to repeated-key structure.",

    securityInfo: {
      keySize: "Keyword length dependent",
      blockSize: "1 character",
      level: "Low today",
      status: "Historical / Broken",
      note:
        "Vigenère is educationally important but insecure when the keyword repeats.",
      warningPills: [
        "Repeated-key weakness",
        "Kasiski attackable",
        "Pattern leakage"
      ],
      compareNotes:
        "Vigenère is historically stronger than Caesar, but still incomparably weaker than AES."
    }
  },

  hill: {
    title: "Hill Cipher",
    shortTitle: "Hill",
    category: "Classical Cryptography",
    type: "Block Substitution Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "hill", "matrix", "linear algebra", "determinant",
      "inverse matrix", "mod 26"
    ],
    preview:
      "A matrix-based classical cipher that encrypts blocks of letters using modular linear algebra.",
    difficultyLevel: 4,
    difficultyLabel: "Advanced Classical",
    difficultyDescription:
      "Best for learners exploring matrix multiplication, determinants, and inverses in modular arithmetic.",

    definition:
      "The Hill cipher encrypts blocks of letters by treating them as vectors and multiplying them by an invertible key matrix modulo 26.",

    history:
      "Invented by Lester S. Hill in 1929, it was notable for bringing matrix algebra directly into cryptography.",

    encFormula: "C = K·P mod 26",
    decFormula: "P = K⁻¹·C mod 26",

    variables: [
      "K = invertible key matrix modulo 26",
      "P = plaintext vector",
      "C = ciphertext vector",
      "K⁻¹ = inverse matrix modulo 26"
    ],

    encSteps: [
      "Choose a block size and a matching square key matrix.",
      "Convert plaintext letters into numeric vectors.",
      "Multiply each vector by the matrix K.",
      "Reduce each component modulo 26.",
      "Convert the result back to letters."
    ],

    decSteps: [
      "Find the inverse matrix K⁻¹ modulo 26.",
      "Convert ciphertext into vectors.",
      "Multiply each ciphertext vector by K⁻¹.",
      "Reduce modulo 26.",
      "Convert the result back to plaintext."
    ],

    math:
      "The Hill cipher is based on linear transformations in modular arithmetic. Decryption is only possible if the determinant of the key matrix is invertible modulo 26.",

    example: [
      "Matrix: [[3,3],[2,5]]",
      "Plaintext pair: HE → [7,4]",
      "Multiply K·P and reduce modulo 26",
      "Convert numeric result back to letters",
      "Decryption requires the inverse matrix modulo 26"
    ],

    advantages: [
      "Excellent use of linear algebra in cryptography.",
      "Encrypts blocks rather than single characters.",
      "Useful for teaching determinants, inverses, and modular matrices."
    ],

    limitations: [
      "Requires invertible key matrices.",
      "Formatting and matrix choice matter greatly.",
      "Still vulnerable to mathematical attacks."
    ],

    securityIssues: [
      "Known plaintext can reveal the key matrix.",
      "Linear structure is fundamentally weak.",
      "Invalid matrices can make decryption impossible."
    ],

    applications:
      "Used almost entirely in education and mathematical cryptography courses.",

    notes:
      "Hill is one of the best educational examples of how higher mathematics enters cryptography.",

    securityInfo: {
      keySize: "Depends on matrix dimensions",
      blockSize: "Matrix dimension",
      level: "Low",
      status: "Educational / Obsolete",
      note:
        "Hill is mathematically rich but not secure against modern attack methods.",
      warningPills: [
        "Linear structure",
        "Known-plaintext vulnerable",
        "Requires invertible matrix"
      ],
      compareNotes:
        "Hill is much more mathematical than Caesar, but modern secure systems avoid such directly linear structure."
    }
  },

  railfence: {
    title: "Rail Fence Cipher",
    shortTitle: "Rail Fence",
    category: "Transposition Ciphers",
    type: "Transposition Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "rail fence", "transposition", "zigzag", "rails", "position cipher"
    ],
    preview:
      "A zigzag transposition cipher that rearranges character positions across multiple rails.",
    difficultyLevel: 1,
    difficultyLabel: "Beginner",
    difficultyDescription:
      "A very visual cipher for introducing transposition rather than substitution.",

    definition:
      "The Rail Fence cipher writes text in a zigzag pattern across a chosen number of rails and then reads it row by row.",

    history:
      "Rail Fence is one of the simplest examples of transposition. It does not change symbols themselves, only their positions.",

    encFormula:
      "Write plaintext across r rails in zigzag form, then read rails row by row",
    decFormula:
      "Reconstruct zigzag positions, refill rails with ciphertext, then read diagonally",

    variables: [
      "r = number of rails",
      "The cipher depends on character positions rather than alphabet substitution"
    ],

    encSteps: [
      "Choose the number of rails.",
      "Write plaintext diagonally down and up across the rails.",
      "Read the rows from top to bottom."
    ],

    decSteps: [
      "Reconstruct the zigzag pattern.",
      "Place ciphertext letters into the rails according to that pattern.",
      "Read along the zigzag path to recover plaintext."
    ],

    math:
      "Rail Fence is a permutation cipher. Instead of changing letter identities, it rearranges where characters appear.",

    example: [
      "Plaintext: WEAREDISCOVERED",
      "Rails: 3",
      "Write text in a zigzag pattern across 3 rails",
      "Read rows to obtain the ciphertext"
    ],

    advantages: [
      "Very easy to visualize.",
      "Useful for teaching transposition.",
      "Good for manual and animated demonstrations."
    ],

    limitations: [
      "Small rail counts are easy to guess.",
      "Letter frequencies remain unchanged.",
      "Does not conceal patterns well."
    ],

    securityIssues: [
      "Easy to brute force over small rail counts.",
      "Structure is often recoverable from ciphertext length and shape.",
      "Preserves all symbol statistics."
    ],

    applications:
      "Used in education, puzzles, and beginner cryptography demonstrations.",

    notes:
      "Rail Fence is especially suitable for animated visualization because the zigzag pattern is easy to show.",

    securityInfo: {
      keySize: "Small (rail count)",
      blockSize: "N/A",
      level: "Very Low",
      status: "Broken / Educational",
      note:
        "Rail Fence is visually interesting but cryptographically very weak.",
      warningPills: [
        "Rail count brute-forceable",
        "Frequency preserved",
        "Position-only secrecy"
      ],
      compareNotes:
        "It differs from substitution ciphers by reordering positions, but that alone is not enough for meaningful security."
    }
  },

  columnar: {
    title: "Columnar Transposition Cipher",
    shortTitle: "Columnar",
    category: "Transposition Ciphers",
    type: "Transposition Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "columnar", "transposition", "keyword", "grid", "columns"
    ],
    preview:
      "A keyword-based transposition cipher that writes text into rows and reads columns in sorted key order.",
    difficultyLevel: 2,
    difficultyLabel: "Beginner–Intermediate",
    difficultyDescription:
      "A structured transposition cipher that shows how keywords control reordering.",

    definition:
      "Columnar transposition writes plaintext into rows under a keyword and reads columns according to the alphabetical order of the keyword letters.",

    history:
      "Columnar transposition was historically important and was often combined with substitution methods for stronger classical systems.",

    encFormula:
      "Arrange text in rows under a keyword, then read columns in sorted keyword order",
    decFormula:
      "Restore column lengths and original column order, then read row by row",

    variables: [
      "Keyword determines the order in which columns are read",
      "This is a positional cipher, not a symbol-substitution cipher"
    ],

    encSteps: [
      "Choose a keyword.",
      "Write plaintext into rows beneath the keyword columns.",
      "Sort columns according to the keyword letters.",
      "Read down the columns in sorted order."
    ],

    decSteps: [
      "Determine the length of each column.",
      "Fill ciphertext into sorted columns.",
      "Restore the original keyword order.",
      "Read the table row by row."
    ],

    math:
      "This cipher is another permutation over character positions. It is useful for demonstrating how secret orderings can act as keys.",

    example: [
      "Keyword: ZEBRA",
      "Write plaintext row by row under the keyword",
      "Sort columns alphabetically by keyword letters",
      "Read columns in that sorted order"
    ],

    advantages: [
      "Shows how keywords can define permutations.",
      "More structured than Rail Fence.",
      "Useful in historical cryptography lessons."
    ],

    limitations: [
      "Does not alter symbol identities.",
      "Keyword length and structure leak information.",
      "Can be reconstructed with enough ciphertext."
    ],

    securityIssues: [
      "Keyword length may be estimated.",
      "Grid structure can often be recovered.",
      "Only rearranges positions, not symbols."
    ],

    applications:
      "Used mainly in educational cryptography and historical examples.",

    notes:
      "Columnar transposition is a strong teaching example for how permutation-based systems differ from substitution ciphers.",

    securityInfo: {
      keySize: "Keyword dependent",
      blockSize: "Rectangle structure",
      level: "Very Low",
      status: "Historical / Broken",
      note:
        "Columnar transposition alone is not sufficient to protect information securely.",
      warningPills: [
        "Position-only secrecy",
        "Column structure leak",
        "Reconstruction attacks"
      ],
      compareNotes:
        "It is more organized than Rail Fence, but still dramatically weaker than modern cryptography."
    }
  },

  des: {
    title: "DES (Data Encryption Standard)",
    shortTitle: "DES",
    category: "Modern Symmetric Encryption",
    type: "Feistel Block Cipher",
    implementation: "Educational / Mathematical Demo",
    searchTerms: [
      "des", "data encryption standard", "feistel", "legacy", "deprecated"
    ],
    preview:
      "A historic Feistel block cipher that shaped modern cipher design but is no longer secure.",
    difficultyLevel: 4,
    difficultyLabel: "Advanced",
    difficultyDescription:
      "Useful for learning round-based block ciphers and Feistel structure.",

    definition:
      "DES is a symmetric block cipher built around a Feistel network. It encrypts fixed-size blocks using a series of key-dependent rounds.",

    history:
      "DES became a landmark encryption standard in the 1970s and heavily influenced later symmetric cipher design. Its effective key length eventually became too small for modern security.",

    encFormula:
      "Feistel structure: L_{i+1}=R_i, R_{i+1}=L_i⊕F(R_i,K_i)",
    decFormula:
      "Use the same Feistel structure with round keys applied in reverse order",

    variables: [
      "L_i and R_i = left and right halves of the block at round i",
      "K_i = round subkey",
      "F = round function"
    ],

    encSteps: [
      "Split the block into left and right halves.",
      "Generate round subkeys from the main key.",
      "Apply the Feistel round repeatedly.",
      "Recombine the final halves into ciphertext."
    ],

    decSteps: [
      "Split ciphertext into halves.",
      "Apply the same Feistel structure with subkeys in reverse order.",
      "Recombine halves to recover plaintext."
    ],

    math:
      "DES is historically important because Feistel networks are reversible even when the round function itself is not. This principle became central to many later block ciphers.",

    example: [
      "A plaintext block is divided into two halves.",
      "Round functions mix one half with the other using round keys.",
      "This project presents DES through an educational Feistel-style model."
    ],

    advantages: [
      "Historically foundational in block cipher design.",
      "Excellent for teaching Feistel networks.",
      "Important for understanding how standards evolved."
    ],

    limitations: [
      "The real DES key size is too small today.",
      "Legacy-only from a practical standpoint.",
      "Better studied as a teaching model than as a secure algorithm."
    ],

    securityIssues: [
      "56-bit effective keys are brute-forceable.",
      "DES is fully deprecated for modern protection.",
      "Legacy systems using DES are considered insecure."
    ],

    applications:
      "Historically used in banking, government, and legacy infrastructure. Today mainly studied for educational reasons.",

    notes:
      "In this lab, DES is treated as an educational demo of Feistel structure rather than a modern recommended cipher.",

    securityInfo: {
      keySize: "56-bit effective in real DES",
      blockSize: "64 bits",
      level: "Low",
      status: "Deprecated / Insecure",
      note:
        "DES is no longer acceptable for modern security because its key size is too small.",
      warningPills: [
        "Brute-force vulnerable",
        "Deprecated standard",
        "Legacy only"
      ],
      compareNotes:
        "DES was historically revolutionary, but AES replaced it because DES can no longer protect modern data safely."
    }
  },

  "3des": {
    title: "3DES (Triple DES)",
    shortTitle: "3DES",
    category: "Modern Symmetric Encryption",
    type: "Feistel Block Cipher",
    implementation: "Educational / Mathematical Demo",
    searchTerms: [
      "3des", "triple des", "legacy", "deprecated", "sweet32"
    ],
    preview:
      "A triple-stage DES-based cipher that extended DES temporarily but is now considered legacy technology.",
    difficultyLevel: 4,
    difficultyLabel: "Advanced",
    difficultyDescription:
      "Useful for understanding historical migration from DES to stronger standards.",

    definition:
      "3DES applies DES-style operations three times, usually in an encrypt-decrypt-encrypt sequence, to improve on single DES.",

    history:
      "3DES was introduced as a practical extension of DES for systems that could not immediately migrate to a new standard. It remained important in financial systems for many years.",

    encFormula: "C = E_{K3}(D_{K2}(E_{K1}(P)))",
    decFormula: "P = D_{K1}(E_{K2}(D_{K3}(C)))",

    variables: [
      "K1, K2, K3 = component DES keys",
      "P = plaintext block",
      "C = ciphertext block"
    ],

    encSteps: [
      "Encrypt the block using the first key.",
      "Decrypt the result using the second key.",
      "Encrypt again using the third key."
    ],

    decSteps: [
      "Apply the reverse sequence of operations.",
      "Recover the original plaintext block."
    ],

    math:
      "3DES is historically important because it shows how a weak standard was extended through repeated composition rather than immediate replacement.",

    example: [
      "A block passes through three DES-like stages.",
      "This educational version emphasizes the idea of layered block transformations."
    ],

    advantages: [
      "Historically stronger than DES.",
      "Useful for teaching layered block encryption.",
      "Important in legacy-security discussions."
    ],

    limitations: [
      "Slower than AES.",
      "Uses an older design and smaller block size than modern standards.",
      "No longer recommended for new systems."
    ],

    securityIssues: [
      "Deprecated in many modern standards.",
      "64-bit block size causes practical limitations.",
      "Legacy algorithm with better modern replacements available."
    ],

    applications:
      "Historically important in banking and payment infrastructure, but now being phased out.",

    notes:
      "3DES is useful in education because it shows how cryptography evolves when older algorithms become weak but cannot be replaced immediately.",

    securityInfo: {
      keySize: "Multiple DES keys (legacy design)",
      blockSize: "64 bits",
      level: "Legacy",
      status: "Deprecated for New Systems",
      note:
        "3DES is now considered legacy and should generally be replaced by AES.",
      warningPills: [
        "Legacy algorithm",
        "Slower than AES",
        "Block-size limitations"
      ],
      compareNotes:
        "3DES improved DES historically, but AES is stronger, faster, and more appropriate for new systems."
    }
  },

  aes: {
    title: "AES (Advanced Encryption Standard)",
    shortTitle: "AES",
    category: "Modern Symmetric Encryption",
    type: "Block Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "aes", "advanced encryption standard", "gcm", "modern", "recommended"
    ],
    preview:
      "The modern standard for symmetric encryption, widely used in practical secure systems.",
    difficultyLevel: 5,
    difficultyLabel: "Advanced Modern",
    difficultyDescription:
      "A core modern algorithm for studying practical symmetric cryptography.",

    definition:
      "AES is a modern symmetric block cipher standardized for widespread secure use. It supports strong key sizes such as 128, 192, and 256 bits.",

    history:
      "AES replaced DES as the modern standard for symmetric encryption and is now used across networks, storage systems, messaging applications, and secure protocols.",

    encFormula:
      "AES applies repeated substitution, permutation, row shifting, column mixing, and round key addition",
    decFormula:
      "AES decryption uses inverse round transformations with the corresponding round keys",

    variables: [
      "State = internal 4×4 byte matrix",
      "Round keys = expanded keys derived from the main key",
      "Common key sizes = 128, 192, or 256 bits"
    ],

    encSteps: [
      "Derive round keys from the original key.",
      "Apply an initial AddRoundKey step.",
      "Perform multiple rounds of substitution and permutation.",
      "Produce the final ciphertext block.",
      "In this lab, AES is handled through browser Web Crypto for practical execution."
    ],

    decSteps: [
      "Use the same key material to derive round keys.",
      "Apply inverse round operations in reverse order.",
      "Recover the original plaintext if integrity checks succeed."
    ],

    math:
      "AES operates on bytes using finite field arithmetic rather than simple mod-26 letter arithmetic. Its structure combines nonlinearity, diffusion, and carefully designed round transformations.",

    example: [
      "AES is usually not performed by hand because it operates on bytes and internal state matrices.",
      "In this browser lab, AES-GCM uses a secret and a random IV to produce authenticated ciphertext."
    ],

    advantages: [
      "Modern and widely trusted.",
      "Efficient in both software and hardware.",
      "Strong security when used with proper modes and key handling."
    ],

    limitations: [
      "Requires correct key management and IV usage.",
      "Implementation mistakes can create vulnerabilities.",
      "Harder to understand manually than classical ciphers."
    ],

    securityIssues: [
      "Weak passwords can undermine strong encryption.",
      "Nonce or IV misuse can be dangerous.",
      "Security depends heavily on correct implementation and usage."
    ],

    applications:
      "Used in TLS, secure storage, disk encryption, VPNs, messaging apps, databases, mobile security, and cloud infrastructure.",

    notes:
      "AES is one of the few algorithms in this lab that truly represents practical modern security when used correctly.",

    securityInfo: {
      keySize: "128 / 192 / 256 bits",
      blockSize: "128 bits",
      level: "High",
      status: "Modern / Recommended",
      note:
        "AES is considered secure when implemented and used correctly with safe modes and key management.",
      warningPills: [
        "Protect secret keys",
        "Use safe IV/nonce handling",
        "Implementation quality matters"
      ],
      compareNotes:
        "Compared with DES, 3DES, RC4, and classical ciphers, AES is the practical modern standard for symmetric encryption."
    }
  },

  rc4: {
    title: "RC4",
    shortTitle: "RC4",
    category: "Modern Symmetric Encryption",
    type: "Stream Cipher",
    implementation: "Practical Browser Implementation",
    searchTerms: [
      "rc4", "stream cipher", "xor", "deprecated", "biased keystream"
    ],
    preview:
      "A historically important stream cipher that encrypts by XORing plaintext with a generated keystream.",
    difficultyLevel: 3,
    difficultyLabel: "Intermediate–Advanced",
    difficultyDescription:
      "Useful for understanding stream ciphers and XOR-based processing.",

    definition:
      "RC4 is a stream cipher that generates a pseudorandom keystream and combines it with plaintext using XOR. The same operation is used for decryption.",

    history:
      "RC4 was once very widely used in protocols such as WEP and early TLS, but statistical weaknesses in its keystream made it unsuitable for modern secure use.",

    encFormula: "C = P ⊕ K_s",
    decFormula: "P = C ⊕ K_s",

    variables: [
      "P = plaintext bytes",
      "C = ciphertext bytes",
      "K_s = generated keystream bytes",
      "⊕ = XOR"
    ],

    encSteps: [
      "Initialize the RC4 state array.",
      "Shuffle the state using the key scheduling algorithm.",
      "Generate a keystream byte by byte.",
      "XOR plaintext bytes with the keystream."
    ],

    decSteps: [
      "Recreate the same state using the same key.",
      "Generate the identical keystream.",
      "XOR ciphertext bytes with the keystream to recover plaintext."
    ],

    math:
      "RC4 demonstrates how stream ciphers differ from block ciphers. The core reversible operation is XOR, which is its own inverse.",

    example: [
      "If plaintext byte = 65 and keystream byte = 12, ciphertext byte = 65 XOR 12",
      "Applying XOR with the same keystream again restores the original value"
    ],

    advantages: [
      "Conceptually simple to explain.",
      "Useful for teaching keystream generation and XOR.",
      "Historically important in stream cipher study."
    ],

    limitations: [
      "Not secure for modern applications.",
      "Keystream generation is statistically flawed.",
      "Should not be used in new systems."
    ],

    securityIssues: [
      "Known keystream biases leak information.",
      "Deprecated in TLS and insecure in multiple historical contexts.",
      "Unsafe if used carelessly or reused incorrectly."
    ],

    applications:
      "Studied today mainly for historical and educational reasons.",

    notes:
      "RC4 is valuable for teaching stream cipher concepts, but it must be accompanied by strong warnings.",

    securityInfo: {
      keySize: "Variable",
      blockSize: "Stream cipher (no fixed block)",
      level: "Low / Deprecated",
      status: "Deprecated / Insecure",
      note:
        "RC4 should not be used in modern secure systems because of known statistical weaknesses.",
      warningPills: [
        "Biased keystream",
        "Deprecated in protocols",
        "Unsafe for new systems"
      ],
      compareNotes:
        "RC4 is far weaker in practice than AES and should be treated as a historical cautionary example."
    }
  },

  rsa: {
    title: "RSA",
    shortTitle: "RSA",
    category: "Public Key Cryptography",
    type: "Asymmetric Encryption",
    implementation: "Educational / Mathematical Demo",
    searchTerms: [
      "rsa", "public key", "modular exponentiation", "factoring", "digital signature"
    ],
    preview:
      "A foundational public-key cryptosystem based on modular exponentiation and the hardness of factoring.",
    difficultyLevel: 5,
    difficultyLabel: "Advanced Public Key",
    difficultyDescription:
      "A core concept for learning asymmetric cryptography and modular arithmetic.",

    definition:
      "RSA is a public-key cryptosystem that uses a public key for encryption or verification and a private key for decryption or signing.",

    history:
      "RSA was one of the first practical public-key systems and fundamentally changed secure communication by solving the key distribution problem.",

    encFormula: "C = M^e mod n",
    decFormula: "M = C^d mod n",

    variables: [
      "M = plaintext message integer",
      "C = ciphertext integer",
      "e = public exponent",
      "d = private exponent",
      "n = modulus"
    ],

    encSteps: [
      "Generate or provide public key values (e,n).",
      "Convert message data into integers smaller than n.",
      "Raise each message unit to the power e modulo n.",
      "Transmit the resulting ciphertext values."
    ],

    decSteps: [
      "Use private key values (d,n).",
      "Raise each ciphertext unit to the power d modulo n.",
      "Convert the recovered integers back into plaintext."
    ],

    math:
      "RSA relies on modular exponentiation over a composite modulus n = pq. Its practical security depends on the difficulty of factoring large semiprimes and deriving the private key from public information.",

    example: [
      "Public key: (17, 3233)",
      "Private key: (2753, 3233)",
      "Encrypt a message byte as M^17 mod 3233",
      "Decrypt it as C^2753 mod 3233"
    ],

    advantages: [
      "Introduces practical public-key encryption.",
      "Also supports digital signatures.",
      "Central to understanding public-key infrastructure."
    ],

    limitations: [
      "Much slower than symmetric encryption.",
      "Real deployments require padding and standards compliance.",
      "Toy values are educational only."
    ],

    securityIssues: [
      "Textbook RSA without padding is insecure.",
      "Small key sizes are unsafe.",
      "Implementation mistakes can defeat the underlying mathematics."
    ],

    applications:
      "Used in certificates, signatures, secure email, key exchange, and many PKI systems.",

    notes:
      "In educational tools, RSA is often shown with toy values so students can see the arithmetic. These values are not secure.",

    securityInfo: {
      keySize: "Typically 2048+ bits in real systems",
      blockSize: "Message integer less than n",
      level: "High with correct implementation",
      status: "Still Used / Standards Required",
      note:
        "RSA can be secure in practice, but only with large keys, correct padding, and trusted implementations.",
      warningPills: [
        "Textbook RSA is insecure",
        "Padding is essential",
        "Toy keys are not secure"
      ],
      compareNotes:
        "RSA remains important, but ECC often offers similar security with smaller keys and better efficiency."
    }
  },

  elgamal: {
    title: "ElGamal",
    shortTitle: "ElGamal",
    category: "Public Key Cryptography",
    type: "Asymmetric Encryption",
    implementation: "Educational / Mathematical Demo",
    searchTerms: [
      "elgamal", "discrete logarithm", "probabilistic encryption",
      "public key", "ephemeral key"
    ],
    preview:
      "A public-key system based on discrete logarithms and fresh randomness.",
    difficultyLevel: 5,
    difficultyLabel: "Advanced Public Key",
    difficultyDescription:
      "Excellent for understanding randomness, discrete-log assumptions, and probabilistic encryption.",

    definition:
      "ElGamal is a public-key encryption system based on exponentiation in a finite group and the hardness of the discrete logarithm problem.",

    history:
      "Introduced by Taher ElGamal in 1985, it became an important example of probabilistic public-key encryption and influenced later cryptographic systems.",

    encFormula: "c₁ = g^k mod p,  c₂ = m·y^k mod p",
    decFormula: "m = c₂·(c₁^x)⁻¹ mod p",

    variables: [
      "p = prime modulus",
      "g = generator",
      "x = private key",
      "y = g^x mod p = public key",
      "k = random ephemeral value"
    ],

    encSteps: [
      "Choose parameters p and g and publish y = g^x mod p.",
      "Choose a fresh random k.",
      "Compute c₁ = g^k mod p.",
      "Compute the shared factor y^k mod p.",
      "Multiply the plaintext value by that factor modulo p."
    ],

    decSteps: [
      "Compute c₁^x mod p to reconstruct the shared factor.",
      "Invert the shared factor modulo p.",
      "Multiply by c₂ to recover the plaintext."
    ],

    math:
      "ElGamal relies on the discrete logarithm problem and on fresh randomness. Reusing the same ephemeral value k can completely break security.",

    example: [
      "Public values: p, g, y",
      "Choose random k",
      "Compute c₁ = g^k mod p",
      "Compute c₂ = m·y^k mod p",
      "Ciphertext is the pair (c₁, c₂)"
    ],

    advantages: [
      "Strong example of probabilistic encryption.",
      "Introduces discrete-log-based public-key cryptography.",
      "Shows why randomness matters."
    ],

    limitations: [
      "Ciphertexts are larger than plaintext.",
      "Requires good randomness.",
      "Educational parameter sets are not secure."
    ],

    securityIssues: [
      "Reusing k is catastrophic.",
      "Weak primes or parameters can break security.",
      "Production use requires careful standards."
    ],

    applications:
      "Used in theory, signatures, and public-key teaching related to discrete logarithms.",

    notes:
      "ElGamal is best shown with transparent arithmetic and strong warnings about parameter quality and randomness.",

    securityInfo: {
      keySize: "Large prime/group parameters required in practice",
      blockSize: "Message must fit field representation",
      level: "High with proper parameters",
      status: "Specialized / Educational in this lab",
      note:
        "ElGamal can be secure, but educational demo values are not safe for real use.",
      warningPills: [
        "Fresh randomness required",
        "Small demo values insecure",
        "Ciphertext expansion"
      ],
      compareNotes:
        "ElGamal is powerful and elegant, but in practice users often encounter RSA or ECC-based systems more directly."
    }
  },

  ecc: {
    title: "Elliptic Curve Cryptography (ECC)",
    shortTitle: "ECC",
    category: "Public Key Cryptography",
    type: "Asymmetric Encryption / Key Agreement",
    implementation: "Educational / Mathematical Demo",
    searchTerms: [
      "ecc", "elliptic curve", "point multiplication", "ecdh",
      "public key", "modern asymmetric"
    ],
    preview:
      "Modern public-key cryptography based on elliptic curve point operations over finite fields.",
    difficultyLevel: 5,
    difficultyLabel: "Expert-Level Concept",
    difficultyDescription:
      "An advanced topic combining algebraic structure with practical modern public-key security.",

    definition:
      "ECC uses the algebraic structure of elliptic curves over finite fields to create efficient public-key systems for encryption, key exchange, and signatures.",

    history:
      "ECC became highly important because it provides strong security with smaller keys than many older public-key methods such as RSA.",

    encFormula: "C₁ = kG,  S = kQ",
    decFormula: "S = dC₁",

    variables: [
      "G = base point on the curve",
      "d = private scalar",
      "Q = public point = dG",
      "k = ephemeral scalar"
    ],

    encSteps: [
      "Choose curve parameters and a base point.",
      "Generate a private scalar and corresponding public point.",
      "Use an ephemeral scalar to derive a temporary public point.",
      "Compute a shared point and derive masking information from it."
    ],

    decSteps: [
      "Use the private scalar and the received point component.",
      "Recompute the same shared point.",
      "Recover the masking information and reconstruct the plaintext."
    ],

    math:
      "ECC relies on scalar multiplication of points on elliptic curves. Its security is based on the difficulty of the elliptic curve discrete logarithm problem.",

    example: [
      "Public point Q = dG",
      "Sender computes C₁ = kG and shared point S = kQ",
      "Receiver computes S = dC₁",
      "Both derive the same shared point"
    ],

    advantages: [
      "Strong security with smaller keys.",
      "Efficient on constrained devices.",
      "Widely used in modern secure systems."
    ],

    limitations: [
      "Mathematically more complex than RSA.",
      "Requires careful parameter and curve selection.",
      "Toy educational curves are not secure."
    ],

    securityIssues: [
      "Poor curve choices can create vulnerabilities.",
      "Implementation quality is critical.",
      "Small demo curves must never be treated as secure."
    ],

    applications:
      "Used in TLS, mobile security, secure messaging, digital signatures, embedded systems, and cryptocurrencies.",

    notes:
      "ECC is modern and practical, but teaching versions typically use toy curves so the arithmetic remains visible.",

    securityInfo: {
      keySize: "Smaller than RSA for similar security",
      blockSize: "Point / hybrid scheme dependent",
      level: "High with standard curves",
      status: "Modern / Recommended",
      note:
        "ECC is considered strong when implemented with standardized curves and trusted libraries.",
      warningPills: [
        "Use standard curves",
        "Toy curves are educational only",
        "Implementation quality critical"
      ],
      compareNotes:
        "ECC often offers comparable security to RSA with smaller keys and better efficiency, especially in mobile and embedded environments."
    }
  }
};

window.ALGORITHM_ORDER = [
  "caesar",
  "monoalphabetic",
  "affine",
  "playfair",
  "vigenere",
  "hill",
  "railfence",
  "columnar",
  "des",
  "3des",
  "aes",
  "rc4",
  "rsa",
  "elgamal",
  "ecc"
];

window.ALGORITHM_GROUPS = {
  classicalSubstitution: [
    "caesar",
    "monoalphabetic",
    "affine",
    "playfair",
    "vigenere",
    "hill"
  ],
  transposition: [
    "railfence",
    "columnar"
  ],
  modernSymmetric: [
    "des",
    "3des",
    "aes",
    "rc4"
  ],
  publicKey: [
    "rsa",
    "elgamal",
    "ecc"
  ]
};