# PROJECT REPORT

### 1. INTRODUCTION
**1.1 INTRODUCTION TO THE PROJECT**
AetherScan is an advanced code vulnerability scanning tool designed to automatically identify, categorize, and propose remediations for security flaws in source code. By integrating static analysis, Machine Learning (ML), and Deep Learning (DL) models, the system provides developers with an intelligent, multi-layered approach to securing their codebase. The primary goal is to shift security to the left, enabling early detection of vulnerabilities like SQL Injection, Command Injection, and Hardcoded Passwords in the software development lifecycle.

**1.2 STATEMENT OF THE PROBLEM**
Modern software development moves rapidly, often prioritizing feature delivery over rigorous security testing. Traditional static application security testing (SAST) tools suffer from high false-positive rates and lack context-aware analysis, leading to alert fatigue among developers. Furthermore, manual code reviews are time-consuming and prone to human error. There is a pressing need for an intelligent vulnerability scanning solution that seamlessly integrates into the development workflow, providing accurate detection and actionable remediation advice without overwhelming the developer.

**1.3 SYSTEM SPECIFICATIONS**
*   **Hardware Requirements:**
    *   Processor: Multi-core CPU (e.g., Intel Core i5/i7 or AMD equivalency).
    *   RAM: Minimum 8 GB (16+ GB recommended for Deep Learning model training computations).
    *   Storage: Minimum 20 GB of available disk space for datasets and local models.
*   **Software Requirements:**
    *   Operating System: Windows, macOS, or Linux.
    *   Programming Languages: Python 3.9+.
    *   Framework: Django (Backend Web Application).
    *   Libraries: TensorFlow/Keras, Scikit-Learn, Pandas, NumPy.

### 2. LITERATURE SURVEY
The field of automated vulnerability detection has evolved significantly over the past decade. Early approaches relied entirely on predefined rules and regular expressions (Regex) to detect known insecure coding patterns. While effective for simple flaws like hardcoded credentials, these methods failed to understand code semantics. 

Recent advancements have applied Natural Language Processing (NLP) and Machine Learning techniques to source code. Researchers have successfully utilized TF-IDF combined with traditional classifiers to identify anomalous code snippets based on statistical probability. State-of-the-art approaches leverage Deep Learning—specifically Recurrent Neural Networks (RNNs) and Long Short-Term Memory (LSTM) networks—to capture the sequential dependencies and deeper context within the code, significantly improving the detection of complex vulnerabilities. This project builds upon these concepts by proposing an ensemble approach combining targeted Static AST analysis, ML, and DL.

### 3. SYSTEM ANALYSIS
**3.1 EXISTING SYSTEM**
Existing basic security tools typically rely on generic regular expressions and basic Abstract Syntax Tree (AST) parsing. Many open-source linters can detect superficial issues but lack the intelligence to correlate context or learn from vast historical vulnerability datasets. High-end commercial tools exist but often lack transparency, are difficult to customize, and require substantial configuration to integrate locally.

**3.2 LIMITATIONS OF THE EXISTING SYSTEM**
*   **High False Positives:** Rule-based systems frequently flag secure code that happens to match a naive text pattern.
*   **Inability to Learn:** Traditional systems cannot adapt to new vulnerability patterns without manual rule creation and updates.
*   **Lack of Context:** Basic linters fail to track data flow or understand the broader semantic structure of code blocks.
*   **Poor Educational Value:** Many tools simply point out the error without providing actionable, context-aware remediation.

**3.3 PROPOSED SYSTEM**
The proposed system is a robust web-based application offering a multi-engine analysis approach. When a developer submits code, it is concurrently processed by:
1.  **Static Analyzer:** Utilizes Regex and AST tracking for 100% precision on well-known critical flaws (e.g., `eval()` usage).
2.  **Machine Learning Analyzer:** Uses TF-IDF and Stochastic Gradient Descent (SGD) for statistical anomaly detection.
3.  **Deep Learning Analyzer:** Uses an LSTM network to capture sequential code context.

The system aggregates these engine results to produce a final confidence rating and risk level. Additionally, it features an Intelligent Advisor module backed by a localized Knowledge Base that explains the vulnerability and suggests localized, precise code fixes.

**3.4 ADVANTAGES OF THE PROPOSED SYSTEM**
*   **Multi-Layered Accuracy:** Overcomes the rigidness of standard SAST tools through the pattern-recognition capabilities of ML and DL.
*   **Intelligent Remediation:** Provides actionable, secure code alternatives via an internal Knowledge Base rather than relying on external web lookups.
*   **Explainability:** Clearly details why a piece of code was flagged, assisting developers in understanding security methodologies.
*   **Adaptive Learning Architecture:** The ML and DL models can be continually retrained on incoming JSONL and Parquet vulnerability datasets to detect emerging threats.

### 4. SYSTEM DESIGN
**4.1 HIGH LEVEL DESIGN (ARCHITECTURAL)**
The architecture follows a modular configuration centered around the Django framework:
*   **Presentation Layer (Frontend):** HTML, CSS, and JavaScript interface allowing users to input raw source code and view interactive security report dashboards.
*   **Application Layer (Backend):** Django orchestrates HTTP requests, form validations, routing, and invokes the core Analysis Engine.
*   **Analysis Engine Layer:** The primary orchestrator computing concurrent Static, ML, and DL analytics, before tallying the final confidence algorithm.
*   **Knowledge Representation:** A structured internal dictionary acting as the Advisor, supplying contextual descriptions, severities, and remediation templates based on the specific flaws detected by the analyzers.

**4.2 LOW LEVEL DESIGN**
*   `engine.py`: Contains the core logic instantiating `StaticAnalyzer`, `MLAnalyzer`, `DeepAnalyzer`, and the scoring mechanisms to calculate risk categories (Low, Medium, High).
*   `views.py`: Controls route handling, safely passing user payloads to the engine, and binding the serialized analytical output to the frontend templates.
*   `train_models.py`: A self-contained script tasked with verifying dataset directories, preprocessing mixed unstructured code formats, managing the Keras tokenizers, training algorithms, and outputting the final `.pkl` and `.h5` model states.

### 5. DATA COLLECTION AND PREPARATION
**5.1 DATA SOURCES**
The system's analytical intelligence relies on extensive external vulnerability datasets, predominantly utilizing the MSR 20 Code Vulnerability CSV Dataset alongside Vulnerable Programming Dataset JSON collections and BigVul benchmarks. These files map real-world software project patches, distinguishing vulnerable unpatched logic from its securely patched variant.

**5.2 DATA PROFILING**
The imported datasets consist of structured representations containing raw code content and binary ground-truth labels (0 for Safe, 1 for Vulnerable). Given the diverse aggregation of repositories, the data exhibits inherent noise, differing indentation, scattered escape characters, and variations in programming language dialects.

**5.3 DATA CLEANING AND PREPROCESSING**
Rigorous data preparation steps were implemented prior to model training:
*   **Extraction:** Processing `files_changed` differential patch blocks to reliably split deleted (vulnerable) lines from added (safe) lines.
*   **Normalization:** Operating custom regex sanitization to strip redundant whitespace, standardize line returns, and normalize syntax logic across snippets.
*   **De-duplication:** Registering unique tokens in memory arrays to prevent target data leakage and algorithmic train-bias.
*   **Vectorization & Padding:** Mapping characters/words to integers via TensorFlow Tokenizers and ensuring sequence padding so the models evaluate fixed-dimension inputs.

### 6. EXPLORATORY DATA ANALYSIS
**6.1 DATA VISUALIZATION TECHNIQUES**
During early framework engineering, the underlying datasets were scrutinized to evaluate class imbalances by observing the aggregate quantities of 'safe' versus 'vulnerable' source code snippets.

**6.2 UNIVARIATE AND BIVARIATE ANALYSIS**
*   **Univariate Analysis:** Analyzed the distribution profiles of vulnerability classifications (checking constraints against common errors like input validation omissions).
*   **Bivariate Analysis:** Investigated code snippet length alongside vulnerability likelihood—ensuring models learned semantic risk factors rather than simply penalizing longer blocks of code. Class weighting procedures were instituted directly into model training to counteract label distribution skews. 

### 7. METHODOLOGY
**7.1 DATA MODELS**
To establish analytical excellence, two distinct modeling paradigms were programmed:
*   **Statistical (Bag-of-Words paradigm):** Leveraging Term Frequency-Inverse Document Frequency (TF-IDF) pipelines to track keyword clusters.
*   **Sequential (Recurrent architectures):** Deep semantic mappings passing dimensional embeddings through continuous network states to mimic language understanding.

**7.2 MODEL SELECTION**
*   **SGD Classifier:** Chosen for the ML layer due to its exceptional efficiency over sparse, high-dimensional arrays generated by TF-IDF, as well as its memory capabilities.
*   **LSTM (Long Short-Term Memory):** Chosen for the DL pipeline due to neural gating mechanisms that inherently remember long-range logical sequences, vital for detecting flaws spanned across multiple lines of functions.

**7.3 MODEL BUILDING**
*   **ML Pipeline:** Initiated via Scikit-Learn utilizing a `GridSearchCV` parameter grid for optimization (assessing alpha intervals and loss types like 'log_loss' or 'modified_huber'), capping TF-IDF feature matrix tracking.
*   **DL Pipeline:** Constructed securely using the Keras `Sequential` API. Input features are pushed into a 128-dimension `Embedding` layer, iterated through subsequent 128-unit `LSTM` nodes, managed by an explicit 0.5 `Dropout` to deter overfitting, and concluded via a sigmoid activation Dense layer serving binary probability percentages.

**7.4 RESULTS**
Models are actively validated natively via `train_test_split` cross-validation loops tracking weighted F1 scores, precision metrics, and accuracy benchmarks. By ensembling multiple validated engines beneath the master `AnalysisEngine` scope alongside precise AST evaluation, the net output ensures robust analysis capable of highlighting complex coding missteps rapidly.

### 8. TESTING
A structural testing framework validated the robustness of the system:
*   **Unit Detection Testing:** Encompassed feeding known bad patterns (e.g., executing unchecked inputs, hardcoding secrets) directly into the Static Analyzer algorithms to ensure 100% recognition without false-negative bleed.
*   **Integration Testing:** Actively observing the request/response lifecycle bridging Django Views with the multi-model Engine classes, avoiding timeout collisions processing nested token states. 
*   **UI/UX Verification:** Confirming security grade structures (A, B, C, F risk levels), advisory prompts, and dynamic component styling rendered successfully for the end-user. 

### 9. CONCLUSION
This project successfully demonstrates that bridging rigid static rule engines with flexible, adaptive Machine Learning and Deep Learning parameters produces a highly competent code security platform. By resolving the fundamental shortfalls of legacy linear-scanning methodologies and pairing those detections with a local context-aware intelligent Knowledge Base for remediation, the platform provides software engineers with an imperative, educational asset to strengthen contemporary secure coding lifecycles proactively.

### 10. BIBLIOGRAPHY
*   OWASP Top Ten Security Risks Guidance, Open Web Application Security Project.
*   Scikit-learn Developers. (n.d.). Machine Learning in Python.
*   Chollet, F., et al. (n.d.). Keras: Deep Learning for Humans.
*   Abadi, M., et al. (2015). TensorFlow: Large-scale machine learning on heterogeneous systems.
*   ZeoVan (2020). MSR_20_Code_vulnerability_CSV_Dataset. Open-source GitHub repository benchmarks.
*   Various Research Periodicals on software defect prediction using Natural Language Processing models for source code interpretation.
