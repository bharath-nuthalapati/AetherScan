import re
import ast
import numpy as np
import pickle
import os
import logging
import concurrent.futures
from django.conf import settings

logger = logging.getLogger(__name__)

# --- Vulnerability Knowledge Base ---
# This dictionary maps vulnerability types to explainable AI content using simple, non-technical language.
KNOWLEDGE_BASE = {
    'SQL Injection': {
        'description': "User input is mixed directly into a database query, which can let an attacker change how the query runs.",
        'impact': "An attacker may read, modify, or delete sensitive database records.",
        'remediation': """**Use Parameterized Queries:**
Instead of concatenation, use placeholders (like `%s` or `?`) provided by your database driver.

```python
# VULNERABLE:
cursor.execute("SELECT * FROM users WHERE id = " + user_input)

# SECURE:
cursor.execute("SELECT * FROM users WHERE id = %s", [user_input])
```"""
    },
    'Hardcoded Password': {
        'description': "Passwords or secret keys are stored directly in source code where they can be exposed.",
        'impact': "Leaked credentials can provide unauthorized access to systems and data.",
        'remediation': """**Use Environment Variables:**
Store secrets safely outside the codebase, like in environment variables.

```python
import os

# SECURE:
password = os.environ.get('DB_PASSWORD')
```"""
    },
    'MD5 Usage': {
        'description': "The code uses MD5, which is no longer safe for secure hashing needs.",
        'impact': "Attackers can crack hashes more easily and compromise protected data.",
        'remediation': """**Use Stronger Algorithms:**
Use `SHA-256` for integrity or `bcrypt`/`Argon2` for password hashing.

```python
import bcrypt

# SECURE:
hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
```"""
    },
    'Command Injection': {
        'description': "Untrusted input can reach shell commands and may allow unintended command execution.",
        'impact': "Attackers can run unauthorized commands and potentially take over the host.",
        'remediation': """**Use `subprocess` Safely:**
Avoid using `os.system` for running commands.

```python
import subprocess

# SECURE:
subprocess.run(["ls", "-l", user_filename])
```"""
    },
    'Dangerous Function': {
        'description': "The code uses dynamic execution (`eval`/`exec`), which can run attacker-controlled input.",
        'impact': "An attacker may execute arbitrary code with application privileges.",
        'remediation': """**Avoid Dynamic Execution:**
Do not use `eval` or `exec`. If you need to read data structures safely, try `ast.literal_eval`.
"""
    }
}

class StaticAnalyzer:
    """
    Rule-based analysis using AST and Regex.
    Low false positives, high explainability.
    """
    # Pre-compiled regex patterns to avoid recompiling on every scan
    PATTERNS = {
        'SQL Injection': re.compile(r"execute\s*\(\s*['\"].*?\+\s*\w+", re.IGNORECASE),
        'Hardcoded Password': re.compile(r"(password|secret|key)\s*=\s*['\"][^'\"]+['\"]", re.IGNORECASE),
        'MD5 Usage': re.compile(r"md5\(", re.IGNORECASE),
    }

    def analyze(self, code):
        findings = []
        score = 0.0

        lines = code.split('\n')

        for name, pattern in self.PATTERNS.items():
            match = pattern.search(code)
            if match:
                # Find the line number where the match occurred
                vuln_line = ""
                vuln_line_num = 1
                for i, line in enumerate(lines):
                    if pattern.search(line):
                        vuln_line = line.strip()
                        vuln_line_num = i + 1
                        break
                
                kb = KNOWLEDGE_BASE.get(name, {})
                findings.append({
                    'type': name,
                    'category': 'Static (Regex)',
                    'message': f"Possible {name}: pattern matched code that may be exploitable.",
                    'severity': 'High',
                    'description': kb.get('description', 'No detailed description available.'),
                    'remediation': kb.get('remediation', 'No remediation available.'),
                    'line': vuln_line_num,
                    'code_snippet': vuln_line
                })
                score += 0.3

        # 2. AST Checks
        try:
            tree = ast.parse(code)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    if hasattr(node.func, 'id'):
                        if node.func.id in ['eval', 'exec']:
                            kb = KNOWLEDGE_BASE.get('Dangerous Function', {})
                            
                            lineno = getattr(node, 'lineno', 1)
                            snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""

                            findings.append({
                                'type': 'Dangerous Function',
                                'category': 'Static (AST)',
                                'message': f"Use of '{node.func.id}' can execute unsafe input.",
                                'severity': 'Critical',
                                'description': kb.get('description'),
                                'remediation': kb.get('remediation'),
                                'line': lineno,
                                'code_snippet': snippet
                            })
                            score += 0.4
                    elif hasattr(node.func, 'attr'):
                        if node.func.attr == 'system' and hasattr(node.func, 'value') and getattr(node.func.value, 'id', '') == 'os':
                            kb = KNOWLEDGE_BASE.get('Command Injection', {})
                            
                            lineno = getattr(node, 'lineno', 1)
                            snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else ""
                            
                            findings.append({
                                'type': 'Command Injection',
                                'category': 'Static (AST)',
                                'message': "Use of os.system can allow command injection if input is not strictly controlled.",
                                'severity': 'Critical',
                                'description': kb.get('description'),
                                'remediation': kb.get('remediation'),
                                'line': lineno,
                                'code_snippet': snippet
                            })
                            score += 0.4
        except SyntaxError:
            pass # Ignore syntax errors in partial snippets

        return min(score, 1.0), findings

class MLAnalyzer:
    """
    Machine Learning (TF-IDF + SGD).
    Loads pre-trained model.
    """
    def __init__(self):
        self.pipeline = None
        
        # Defer import to prevent slow Django startup
        try:
            from sklearn.feature_extraction.text import TfidfVectorizer
        except ImportError:
            logger.warning("scikit-learn not installed. ML analysis disabled.")
            return

        try:
            model_path = os.path.join(settings.ML_MODELS_DIR, 'ml_model.pkl')
            if os.path.exists(model_path):
                with open(model_path, 'rb') as f:
                    self.pipeline = pickle.load(f)
            else:
                logger.warning(f"ML Model not found at {model_path}. ML analysis disabled.")
        except Exception as e:
            logger.error(f"Failed to load ML model: {e}")

    def analyze(self, code):
        if not self.pipeline: return 0.0, []
        
        try:
            # Predict class (0 or 1)
            # The model was trained on code -> vuln (1)
            prediction = self.pipeline.predict([code])[0]
            # Get probability if available, else use prediction
            if hasattr(self.pipeline, 'predict_proba'):
                prob = self.pipeline.predict_proba([code])[0][1]
            else:
                prob = float(prediction)

            findings = []
            if prob > 0.5:
                findings.append({
                    'type': 'ML Anomaly',
                    'category': 'Machine Learning',
                    'message': f"Code pattern resembles known vulnerabilities (Confidence: {prob:.2f})",
                    'severity': 'Medium',
                    'description': "The Machine Learning model flagged this code snippet based on statistical similarity to known vulnerable code patterns.",
                    'remediation': "Review the code manually. The ML model aggregates various signals and may flag unusual but benign coding styles."
                })
            return prob, findings
        except Exception as e:
            logger.error(f"ML Analysis Error: {e}")
            return 0.0, []

class DeepAnalyzer:
    """
    Deep Learning (LSTM).
    Loads pre-trained model.
    """
    def __init__(self):
        self.model = None
        self.tokenizer = None
        
        # Defer TensorFlow import to prevent blocking Django cold starts
        try:
            import tensorflow as tf
            from tensorflow.keras.models import load_model
            from tensorflow.keras.preprocessing.sequence import pad_sequences
            self.pad_sequences = pad_sequences
        except ImportError:
            logger.warning("TensorFlow not installed. DL analysis disabled.")
            return

        try:
            model_path = os.path.join(settings.ML_MODELS_DIR, 'dl_model.h5')
            token_path = os.path.join(settings.ML_MODELS_DIR, 'tokenizer.pkl')
            
            if os.path.exists(model_path) and os.path.exists(token_path):
                self.model = load_model(model_path)
                with open(token_path, 'rb') as f:
                    self.tokenizer = pickle.load(f)
                self.max_len = 100 # Must match training
            else:
                logger.warning("DL Model or Tokenizer not found. DL analysis disabled.")
        except Exception as e:
            logger.error(f"Failed to load DL model: {e}")

    def analyze(self, code):
        if not self.model or not self.tokenizer: return 0.0, []
        
        try:
            seqs = self.tokenizer.texts_to_sequences([code])
            padded = self.pad_sequences(seqs, maxlen=self.max_len, padding='post', truncating='post')
            
            prob = float(self.model.predict(padded, verbose=0)[0][0])
            findings = []
            if prob > 0.5:
                findings.append({
                    'type': 'DL Anomaly',
                    'category': 'Deep Learning',
                    'message': f"Sequential pattern analysis indicates vulnerability (Confidence: {prob:.2f})",
                    'severity': 'Medium',
                    'description': "The Deep Learning (LSTM) model found sequential token patterns often associated with security flaws.",
                    'remediation': "Deep learning models can detect subtle context. Verify if the code handles user input securely."
                })
                
            return prob, findings
        except Exception as e:
            logger.error(f"DL Analysis Error: {e}")
            return 0.0, []

# --- Singleton Instances (Lazy Loading) ---
_ml_instance = None
_dl_instance = None
_gemini_instance = None

def get_ml_analyzer():
    global _ml_instance
    if _ml_instance is None:
        _ml_instance = MLAnalyzer()
    return _ml_instance

def get_dl_analyzer():
    global _dl_instance
    if _dl_instance is None:
        _dl_instance = DeepAnalyzer()
    return _dl_instance

class GeminiAdvisor:
    def __init__(self):
        self.api_key = getattr(settings, 'GEMINI_API_KEY', None)
        self.model = None
        if self.api_key:
            try:
                # Defer generativeai import
                import google.generativeai as genai
                genai.configure(api_key=self.api_key)
                self.model = genai.GenerativeModel('gemini-flash-latest')
                logger.info("Gemini initialized successfully.")
            except ImportError:
                logger.error("Gemini Error: google-generativeai library not installed.")
            except Exception as e:
                logger.error(f"Failed to init Gemini: {e}")
        else:
            logger.warning("Gemini API Key missing in settings.")

    def get_remediation(self, code_snippet, vulnerability_type):
        if not self.model: return None
        
        try:
            # Shorten to save tokens and time (Optimized)
            code_context = code_snippet[:400] 
            
            prompt = f"""
            You are a secure-code reviewer.
            Vulnerability: {vulnerability_type}

            Code:
            {code_context}

            Return markdown with exactly:
            1) Risk (1 sentence, plain English)
            2) Safer approach (2-3 bullets)
            3) Patched code block
            4) Validation checklist (3 bullets)
            """
            response = self.model.generate_content(prompt)
            return response.text
        except Exception as e:
            logger.error(f"Gemini API Error: {e}")
            return None

    def enhance_findings(self, findings, full_code):
        """
        Enhances top findings with AI remediation.
        """
        if not self.model: return findings
        
        # Prioritize one high/critical finding
        target_finding = None
        for f in findings:
            if f['severity'] in ['Critical', 'High']:
                target_finding = f
                break
        
        if not target_finding:
            for f in findings:
                if f['severity'] == 'Medium':
                    target_finding = f
                    break
            
        if target_finding:
            remediation = self.get_remediation(full_code, target_finding['type'])
            if remediation:
                target_finding['ai_remediation'] = remediation
                target_finding['has_ai_fix'] = True
                
        return findings

def get_gemini_advisor():
    global _gemini_instance
    if _gemini_instance is None:
        _gemini_instance = GeminiAdvisor()
    return _gemini_instance

class AnalysisEngine:
    def __init__(self):
        self.static = StaticAnalyzer()
        self.ml = get_ml_analyzer()    # Singleton
        self.dl = get_dl_analyzer()    # Singleton
        self.advisor = get_gemini_advisor() # Singleton

    def scan(self, code):
        # 1. Static Scan
        static_score, static_logs = self.static.analyze(code)

        # P0: Pre-sort static findings to see if there's a High/Critical finding fast
        severity_order = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
        target_finding = None
        for f in sorted(static_logs, key=lambda x: severity_order.get(x.get('severity', 'Low'), 0), reverse=True):
            if f['severity'] in ['Critical', 'High']:
                target_finding = f
                break

        # 2. Concurrent AI Checks (ML, DL, Gemini)
        ml_score, ml_logs = 0.0, []
        dl_score, dl_logs = 0.0, []
        remediation_text = None

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as executor:
            future_ml = executor.submit(self.ml.analyze, code)
            future_dl = executor.submit(self.dl.analyze, code)
            future_gemini = None
            
            # If static analysis already found a major issue, ask Gemini immediately
            if target_finding:
                future_gemini = executor.submit(self.advisor.get_remediation, code, target_finding['type'])
                
            ml_score, ml_logs = future_ml.result()
            dl_score, dl_logs = future_dl.result()
            
            if future_gemini:
                try:
                    remediation = future_gemini.result()
                    if remediation:
                        remediation_text = remediation
                except Exception as e:
                    logger.error(f"Gemini concurrent error: {e}")

        # 4. Ensemble Voting
        # Weighted: Static (High Precision) > ML > DL (Experimental)
        final_score = (static_score * 0.5) + (ml_score * 0.3) + (dl_score * 0.2)
        
        # Normalize
        final_score_100 = int(min(max(final_score, 0.0), 1.0) * 100)
        
        risk_level = "Low"
        if final_score_100 > 70: risk_level = "High"
        elif final_score_100 > 30: risk_level = "Medium"
        
        # Grading
        if final_score_100 <= 10: grade = 'A'
        elif final_score_100 <= 20: grade = 'B'
        elif final_score_100 <= 40: grade = 'C'
        elif final_score_100 <= 70: grade = 'D'
        else: grade = 'F'
        
        # Confidence
        confidence = 100
        if static_score > 0: confidence = 100
        elif ml_score > 0 or dl_score > 0:
            confidence = int(max(ml_score, dl_score) * 100)
        else: confidence = 95

        all_findings = static_logs + ml_logs + dl_logs
        
        # Apply pre-fetched AI remediation if available
        if target_finding and remediation_text:
            for f in all_findings:
                if f is target_finding:
                    f['ai_remediation'] = remediation_text
                    f['has_ai_fix'] = True
        elif all_findings and not target_finding:
            # Fallback if the only findings were from ML/DL (rarely reaches High usually, but safe fallback)
            all_findings = self.advisor.enhance_findings(all_findings, code)

        enhanced_findings = all_findings

        # P0: Sort findings by severity
        severity_order = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
        enhanced_findings.sort(key=lambda x: severity_order.get(x.get('severity', 'Low'), 0), reverse=True)

        highest_sev = enhanced_findings[0].get('severity', 'Low') if enhanced_findings else 'Low'
        
        # P0: Align risk-level logic with finding severities
        if highest_sev in ['Critical', 'High']:
            risk_level = "High"
        elif highest_sev == 'Medium' and risk_level == 'Low':
            risk_level = "Medium"

        # Normalize specific payload fields to prevent template raw leak
        for f in enhanced_findings:
            f['type'] = f.get('type', 'Unknown Vulnerability')
            f['category'] = f.get('category', 'Static Analysis')
            f['severity'] = f.get('severity', 'Low')
            f['line'] = f.get('line', 'N/A')
            f['code_snippet'] = f.get('code_snippet', '')

        # P0: Executive summary sentence
        issue_cnt = len(enhanced_findings)
        if issue_cnt == 0:
            exec_summary = "No common security vulnerabilities were detected in this scan."
        else:
            top_issue = enhanced_findings[0]['type']
            exec_summary = (
                f"{issue_cnt} vulnerabilit{'ies' if issue_cnt != 1 else 'y'} detected. "
                f"Highest priority: {top_issue}. Address high-severity findings first."
            )

        return {
            'risk_level': risk_level,
            'score': final_score_100,
            'grade': grade,
            'confidence': confidence,
            'executive_summary': exec_summary,
            'findings': enhanced_findings,
            'details': {
                'static_score': static_score,
                'ml_score': ml_score,
                'dl_score': dl_score
            }
        }

