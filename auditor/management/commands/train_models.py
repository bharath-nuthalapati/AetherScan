from django.core.management.base import BaseCommand
import pandas as pd
import numpy as np
import requests
import os
import pickle
import logging
from django.conf import settings
from sklearn.metrics import accuracy_score, classification_report
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import SGDClassifier
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.model_selection import GridSearchCV
import tensorflow as tf
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, LSTM, Embedding, Dropout
from tensorflow.keras.callbacks import EarlyStopping
from tensorflow.keras.preprocessing.text import Tokenizer
from tensorflow.keras.preprocessing.sequence import pad_sequences
import re
import json

logger = logging.getLogger(__name__)

class Command(BaseCommand):
    help = 'Downloads vulnerability dataset and trains models'

    def _stream_json_objects(self, raw_text):
        decoder = json.JSONDecoder()
        idx = 0
        text_len = len(raw_text)
        while idx < text_len:
            while idx < text_len and raw_text[idx].isspace():
                idx += 1
            if idx >= text_len:
                break
            obj, idx = decoder.raw_decode(raw_text, idx)
            if isinstance(obj, dict):
                yield obj

    def _load_json_records(self, dataset_path):
        try:
            with open(dataset_path, 'r', encoding='utf-8') as f:
                raw = f.read()
            stripped = raw.lstrip()
            if stripped.startswith('['):
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, list) else []
            # Supports JSON object streams, pretty-printed "jsonl", and single-line JSON.
            return list(self._stream_json_objects(raw))
        except Exception:
            return []

    def _extract_key_values_from_raw(self, raw_text, key_name):
        # Fallback for malformed JSON files: extract JSON-string field values by key.
        pattern = rf'"{re.escape(key_name)}"\s*:\s*"((?:\\.|[^"\\])*)"'
        matches = re.findall(pattern, raw_text, re.DOTALL)
        values = []
        for m in matches:
            try:
                values.append(json.loads(f'"{m}"'))
            except Exception:
                values.append(m.replace('\\n', '\n').replace('\\"', '"'))
        return values

    def _normalize_code(self, text):
        if not isinstance(text, str):
            return ""
        text = text.replace('\r\n', '\n').replace('\r', '\n').strip()
        return re.sub(r'\s+', ' ', text)

    def handle(self, *args, **kwargs):
        self.stdout.write("Starting model training process...")
        
        # 1. Ensure Directories Exist
        dataset_dir = os.path.join(settings.BASE_DIR, 'vulnerability_datasets')
        model_dir = getattr(settings, 'ML_MODELS_DIR', os.path.join(settings.BASE_DIR, 'auditor', 'ml_models'))
        os.makedirs(dataset_dir, exist_ok=True)
        os.makedirs(model_dir, exist_ok=True)

        # 2. Download Dataset
        csv_path = os.path.join(dataset_dir, 'all_c_cpp_release2.0.csv')
        dataset_url = "https://raw.githubusercontent.com/ZeoVan/MSR_20_Code_vulnerability_CSV_Dataset/master/all_c_cpp_release2.0.csv"
        
        if not os.path.exists(csv_path):
            self.stdout.write(f"Downloading dataset from {dataset_url}...")
            try:
                response = requests.get(dataset_url)
                response.raise_for_status()
                with open(csv_path, 'wb') as f:
                    f.write(response.content)
                self.stdout.write("Download complete.")
            except Exception as e:
                self.stdout.write(self.style.ERROR(f"Failed to download dataset: {e}"))
                return

        # 3. Load and Preprocess Data
        self.stdout.write("Loading dataset...")
        try:
            # We only read the first 1000 rows to ensure speed and stability
            df = pd.read_csv(csv_path, nrows=1000)
            
            X = []
            y = []
            
            # The 'files_changed' column contains JSON with the patch
            if 'files_changed' in df.columns:
                for _, row in df.iterrows():
                    try:
                        # contents are often a single JSON object or a list of them
                        # The CSV format might leave it as a string
                        fc_str = row['files_changed']
                        if not isinstance(fc_str, str): continue
                        
                        # Inspect string to extract patch
                        # Simple regex might be safer than json.loads if format is messy
                        # But let's try straight parsing first (assuming single object based on head)
                        # The view showed ""sha"" which implies CSV double quoting was handled by pandas
                        # so we should have "sha" now.
                        
                        # Sometimes it is a list of patches
                        # We will look for "patch": "..." pattern
                        patches = re.findall(r'"patch":\s*"(.*?)(?<!\\)"', fc_str, re.DOTALL)
                        
                        for patch in patches:
                            # Unescape json string encoding
                            patch_content = patch.replace('\\n', '\n').replace('\\"', '"').replace('\\\\', '\\')
                            
                            # Extract Vulnerable (removed) and Fixed (added) lines
                            vuln_lines = []
                            fixed_lines = []
                            
                            for line in patch_content.split('\n'):
                                if line.startswith('-') and not line.startswith('---'):
                                    vuln_lines.append(line[1:].strip())
                                elif line.startswith('+') and not line.startswith('+++'):
                                    fixed_lines.append(line[1:].strip())
                            
                            if vuln_lines:
                                X.append(self._normalize_code(" ".join(vuln_lines)))
                                y.append(1) # Vulnerable
                            
                            if fixed_lines:
                                X.append(self._normalize_code(" ".join(fixed_lines)))
                                y.append(0) # Safe
                                
                    except Exception as e:
                        continue
            else:
                self.stdout.write(self.style.ERROR(f"Column 'files_changed' not found. Available: {df.columns.tolist()}"))
                return

            self.stdout.write(f"Training on {len(X)} samples generated from patches...")
            
            if len(X) == 0:
                 self.stdout.write(self.style.ERROR("No samples extracted from CSV. Checking fallback..."))
                 
            # 3.1 Load JSONL Dataset (Vulnerable Programming Dataset)
            # 3.2 Load additional local datasets from known machine paths.
            additional_sources = [
                os.path.join(dataset_dir, 'vulerable_codes_programming_languages_dataset.jsonl'),
                os.path.join(
                    os.path.expanduser('~'),
                    'vulnerability_datasets',
                    'Vulnerable_Programming_Dataset',
                    'vulerable_codes_programming_languages_dataset.jsonl',
                ),
                os.path.join(
                    os.path.expanduser('~'),
                    'vulnerability_datasets',
                    'software_vulnerabilities_dataset',
                    'vulnerabilities.jsonl',
                ),
            ]

            added_pos = 0
            added_neg = 0
            seen_samples = set(X)

            for source_path in additional_sources:
                if not os.path.exists(source_path):
                    continue
                records = self._load_json_records(source_path)

                if not records:
                    try:
                        with open(source_path, 'r', encoding='utf-8', errors='ignore') as f:
                            raw_text = f.read()
                    except Exception:
                        raw_text = ""

                    # Regex fallback when malformed escape sequences break JSON parsing.
                    extracted_code = self._extract_key_values_from_raw(raw_text, 'code')
                    extracted_code_snippet = self._extract_key_values_from_raw(raw_text, 'code_snippet')
                    extracted_mitigation = self._extract_key_values_from_raw(raw_text, 'mitigation')

                    for code_text in extracted_code + extracted_code_snippet:
                        code_value = self._normalize_code(code_text)
                        if code_value and code_value not in seen_samples:
                            X.append(code_value)
                            y.append(1)
                            seen_samples.add(code_value)
                            added_pos += 1

                    for safe_text in extracted_mitigation:
                        mitigation_value = self._normalize_code(safe_text)
                        if mitigation_value and mitigation_value not in seen_samples:
                            X.append(mitigation_value)
                            y.append(0)
                            seen_samples.add(mitigation_value)
                            added_neg += 1
                    continue

                for entry in records:
                    code_value = self._normalize_code(entry.get('code') or entry.get('code_snippet'))
                    if code_value and code_value not in seen_samples:
                        X.append(code_value)
                        y.append(1)
                        seen_samples.add(code_value)
                        added_pos += 1

                    # For the software_vulnerabilities_dataset we can treat mitigation as safer variant.
                    mitigation_value = self._normalize_code(entry.get('mitigation'))
                    if mitigation_value and mitigation_value not in seen_samples:
                        X.append(mitigation_value)
                        y.append(0)
                        seen_samples.add(mitigation_value)
                        added_neg += 1

            # 3.3 Load BigVul parquet dataset when available (large external benchmark).
            bigvul_dir = os.path.join(
                os.path.expanduser('~'),
                'vulnerability_datasets',
                'bigvul',
                'data',
            )
            bigvul_limit_per_file = 15000
            if os.path.isdir(bigvul_dir):
                try:
                    parquet_files = [
                        os.path.join(bigvul_dir, f)
                        for f in os.listdir(bigvul_dir)
                        if f.lower().endswith('.parquet')
                    ]
                    for parquet_path in parquet_files:
                        try:
                            bdf = pd.read_parquet(parquet_path, columns=['func_before', 'func_after', 'vul'])
                        except Exception:
                            continue

                        bdf = bdf.dropna(subset=['func_before', 'vul'])
                        if bdf.empty:
                            continue

                        if len(bdf) > bigvul_limit_per_file:
                            # Preserve vulnerable/safe ratio while limiting runtime.
                            sampled_parts = []
                            for label_val, part in bdf.groupby('vul'):
                                frac = min(1.0, bigvul_limit_per_file / len(bdf))
                                sampled_parts.append(part.sample(frac=frac, random_state=42))
                            bdf = pd.concat(sampled_parts).sample(frac=1.0, random_state=42)

                        for _, row in bdf.iterrows():
                            try:
                                label = int(row['vul'])
                            except Exception:
                                continue
                            if label not in (0, 1):
                                continue

                            before_code = self._normalize_code(row.get('func_before'))
                            if before_code and before_code not in seen_samples:
                                X.append(before_code)
                                y.append(label)
                                seen_samples.add(before_code)
                                if label == 1:
                                    added_pos += 1
                                else:
                                    added_neg += 1

                            # For vulnerable rows, patched function is usually safer.
                            if label == 1:
                                after_code = self._normalize_code(row.get('func_after'))
                                if after_code and after_code not in seen_samples:
                                    X.append(after_code)
                                    y.append(0)
                                    seen_samples.add(after_code)
                                    added_neg += 1
                except Exception as e:
                    self.stdout.write(self.style.WARNING(f"BigVul load skipped: {e}"))

            self.stdout.write(
                f"Added extra dataset samples -> vulnerable: {added_pos}, safe: {added_neg}, total: {len(X)}"
            )
            
            if len(X) == 0:
                 self.stdout.write(self.style.ERROR("No samples extracted. Checking fallback..."))
                 # Fallback to dummy data to ensure model files are created
                 X = ["eval(user_input)", "print('hello')"]
                 y = [1, 0]

            # Print class balance before training.
            y_array = np.array(y, dtype=np.int64)
            class_counts = np.bincount(y_array, minlength=2)
            self.stdout.write(
                f"Class distribution [safe(0), vulnerable(1)]: {class_counts.tolist()}"
            )
        except Exception as e:
            self.stdout.write(self.style.ERROR(f"Error loading CSV: {e}"))
            return


        # 4. Train ML Model (TF-IDF + SGD)
        self.stdout.write("Training ML Model (TF-IDF + SGD)...")
        try:
            stratify_labels = y_array if len(np.unique(y_array)) > 1 else None
            X_train_text, X_test_text, y_train_ml, y_test_ml = train_test_split(
                X,
                y_array,
                test_size=0.2,
                random_state=42,
                stratify=stratify_labels,
            )

            ml_pipeline = Pipeline([
                ('tfidf', TfidfVectorizer(
                    max_features=10000,
                    ngram_range=(1, 2),
                    stop_words=None,
                )),
                ('clf', SGDClassifier(
                    loss='modified_huber',
                    penalty='l2',
                    alpha=0.0001,
                    max_iter=1000,
                    random_state=42,
                    class_weight='balanced',
                ))
            ])
            param_grid = {
                'tfidf__min_df': [1, 2],
                'tfidf__sublinear_tf': [True, False],
                'clf__loss': ['modified_huber', 'log_loss'],
                'clf__alpha': [0.0001, 0.00005],
            }
            grid = GridSearchCV(
                estimator=ml_pipeline,
                param_grid=param_grid,
                cv=3,
                scoring='f1_weighted',
                n_jobs=1
            )
            grid.fit(X_train_text, y_train_ml)
            ml_pipeline = grid.best_estimator_
            self.stdout.write(f"Best ML params: {grid.best_params_}")

            y_pred_ml = ml_pipeline.predict(X_test_text)
            accuracy_ml = accuracy_score(y_test_ml, y_pred_ml)

            self.stdout.write(f"ML Accuracy: {accuracy_ml:.4f}")
            self.stdout.write("ML Classification Report:")
            self.stdout.write(classification_report(y_test_ml, y_pred_ml, zero_division=0))
            
            # Save ML Model
            with open(os.path.join(model_dir, 'ml_model.pkl'), 'wb') as f:
                pickle.dump(ml_pipeline, f)
            self.stdout.write(self.style.SUCCESS("ML Model saved."))
        except Exception as e:
            self.stdout.write(self.style.ERROR(f"ML Training failed: {e}"))

        # 5. Train Deep Learning Model (LSTM)
        self.stdout.write("Training Deep Learning Model (LSTM)...")
        try:
            # Tokenizer
            tokenizer = Tokenizer(num_words=5000, oov_token="<OOV>")
            tokenizer.fit_on_texts(X)
            
            # Save Tokenizer
            with open(os.path.join(model_dir, 'tokenizer.pkl'), 'wb') as f:
                pickle.dump(tokenizer, f)

            # Sequence Padding
            max_len = 100 # truncate for performance
            seqs = tokenizer.texts_to_sequences(X)
            padded = pad_sequences(seqs, maxlen=max_len, padding='post', truncating='post')
            
            # Model Arch
            model = Sequential()
            model.add(Embedding(input_dim=5000, output_dim=128, input_length=100))
            model.add(LSTM(128, return_sequences=False))
            model.add(Dropout(0.5))
            model.add(Dense(64, activation='relu'))
            model.add(Dense(1, activation='sigmoid'))
            model.compile(loss='binary_crossentropy', optimizer='adam', metrics=['accuracy'])
            
            X_train, X_val, y_train, y_val = train_test_split(
                np.array(padded),
                y_array,
                test_size=0.2,
                random_state=42,
                stratify=stratify_labels,
            )

            early_stop = EarlyStopping(
                monitor='val_loss',
                patience=3,
                restore_best_weights=True
            )

            class_weight = None
            if class_counts[0] > 0 and class_counts[1] > 0 and class_counts[0] != class_counts[1]:
                class_weight = {0: 1.0, 1: 1.5}
                self.stdout.write(f"Using class_weight: {class_weight}")

            model.fit(
                X_train,
                y_train,
                validation_data=(X_val, y_val),
                epochs=12,
                batch_size=32,
                callbacks=[early_stop],
                class_weight=class_weight,
                verbose=1
            )
            
            # Save DL Model
            model.save(os.path.join(model_dir, 'dl_model.h5'))
            self.stdout.write(self.style.SUCCESS("DL Model saved."))

        except Exception as e:
            self.stdout.write(self.style.ERROR(f"DL Training failed: {e}"))

        self.stdout.write(self.style.SUCCESS("All training tasks completed."))
