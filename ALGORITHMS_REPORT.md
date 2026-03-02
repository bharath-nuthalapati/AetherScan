# Project Algorithms & Methods Report

## Overview
This project utilizes a **Hybrid Analysis Approach** to detect security vulnerabilities in source code. It combines **Static Analysis** (rule-based) with **Machine Learning** and **Deep Learning** to achieve a balance between high precision (finding known patterns) and generalization (finding context-dependent or subtle vulnerabilities).

The core logic is implemented in `auditor/engine.py` and the training logic is in `auditor/management/commands/train_models.py`.

---

## 1. Static Analysis (Rule-Based)
**Purpose:** rapid detection of well-known, high-confidence vulnerability signatures.

### Algorithms & Techniques:
*   **Abstract Syntax Tree (AST) Analysis**:
    *   **Method:** The Python `ast` module parses the source code into a tree structure.
    *   **Logic:** We traverse this tree to find specific function calls that are inherently dangerous, such as `eval()`, `exec()`, or `os.system()`.
    *   **Why used?** AST is safer and more accurate than simple text matching because it understands the code structure (e.g., it won't flag a comment that says `# avoid using eval`).
*   **Regular Expressions (Regex)**:
    *   **Method:** Pre-defined string patterns `re.compile(...)`.
    *   **Logic:** Scans the raw code text for signatures like hardcoded passwords (`password = "..."`) or SQL injection patterns (`execute("..." + user_input)`).
    *   **Why used?** Extremely fast and effective for spotting simple string-based flaws.

---

## 2. Machine Learning (Statistical)
**Purpose:** To detect vulnerabilities based on statistical text patterns that might be too complex for simple regex.

### Algorithms:
*   **Stochastic Gradient Descent (SGD) Classifier**:
    *   **Library:** `scikit-learn`
    *   **Configuration:** `loss='modified_huber'` (allows for probability estimation and is robust to outliers).
    *   **Logic:** It learns a linear decision boundary to separate "Vulnerable" code from "Safe" code based on the presence of specific keywords.
*   **TF-IDF Vectorization** (Feature Extraction):
    *   **Full Name:** Term Frequency-Inverse Document Frequency.
    *   **Logic:** It converts code into numbers. It gives high weight to words that are rare in the entire dataset but frequent in a specific file (likely important keywords) and low weight to common syntactic sugar.
    *   **N-grams:** We use `ngram_range=(1, 2)`, meaning we look at single words ("exec") and pairs of words ("os system") to capture local context.

---

## 3. Deep Learning (Neural Networks)
**Purpose:** To understand the **sequential context** of code. Unlike TF-IDF (which is a "bag of words"), Deep Learning understands the order of tokens.

### Architecture:
*   **LSTM (Long Short-Term Memory)**:
    *   **Type:** Recurrent Neural Network (RNN).
    *   **Logic:** LSTM cells process the code token-by-token, remembering important past information and forgetting irrelevant details. This is crucial for code where the definition of a variable at the start affects its usage at the end.
*   **Word Embeddings**:
    *   **Layer:** `keras.layers.Embedding`
    *   **Logic:** Transforms discrete words into continuous vector spaces. Words like `print` and `log` might end up close to each other in this space, helping the model generalize.

### Workflow:
1.  **Tokenization:** Code is split into a sequence of integers (Top 5000 most common words).
2.  **Padding:** Sequences are padded to a fixed length (100 tokens) to fit into the network.
3.  **Classification:** The LSTM output is fed into a `Dense` layer with a `Sigmoid` activation function to output a probability between 0 and 1.

---

## 4. Ensemble Voting (The "Brain")
**Purpose:** To combine all methods for the final result.

The `AnalysisEngine` class uses a **Weighted Average** formula to calculate the final Risk Score:

$$ \text{Final Score} = (0.5 \times \text{Static}) + (0.3 \times \text{ML}) + (0.2 \times \text{DL}) $$

*   **Static (50%)**: Given the highest weight because if a specific rule (like `eval()`) is triggered, it is almost certainly a vulnerability.
*   **ML (30%)**: Good intermediate signal.
*   **DL (20%)**: Lowest weight because while powerful, it can be prone to false positives on small training sets.

---

## Viva Q&A Cheat Sheet

**Q: Why did you use both ML and Deep Learning?**
**A:** ML (TF-IDF) is fast and good at keyword spotting. DL (LSTM) is slower but understands context (sequence). Using both gives a more robust detection system.

**Q: What is the advantage of your Static Analyzer?**
**A:** It has very low false positives. If it flags something, it's usually a real issue. It also provides specific remediation advice from our Knowledge Base.

**Q: How do you handle code that is too long?**
**A:** For the Deep Learning model, we use **Sequence Padding** to truncate or pad the input to a fixed length (100 tokens) to ensure consistent processing.

**Q: What dataset was used?**
**A:** We trained on the **MSR 20 Code Vulnerability Dataset** and a custom JSONL dataset, containing real-world C/C++ and Python vulnerability patches.
