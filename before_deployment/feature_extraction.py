import os
import json
import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

print("=== FEATURE EXTRACTION STARTED ===")

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

DATASET_PATH = os.path.join(BASE_DIR, "before_deployment", "final_dataset.json")
OWASP_SRC = os.path.join(
    BASE_DIR,
    "owasp-benchmark-java",
    "src",
    "main",
    "java"
)
SAFE_SRC = os.path.join(BASE_DIR, "safe-java")

MODEL_DIR = os.path.join(BASE_DIR, "before_deployment", "models")
os.makedirs(MODEL_DIR, exist_ok=True)

FEATURES_PATH = os.path.join(BASE_DIR, "before_deployment", "features.npy")
LABELS_PATH = os.path.join(BASE_DIR, "before_deployment", "labels.npy")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "tfidf_vectorizer.joblib")

# -------------------------------
# Load dataset metadata
# -------------------------------
with open(DATASET_PATH, "r", encoding="utf-8") as f:
    dataset = json.load(f)

codes = []
labels = []

# -------------------------------
# Load Java source code
# -------------------------------
def load_java_code(filename):
    for base in [OWASP_SRC, SAFE_SRC]:
        for root, _, files in os.walk(base):
            if filename in files:
                try:
                    with open(os.path.join(root, filename), "r", encoding="utf-8", errors="ignore") as f:
                        return f.read()
                except:
                    return None
    return None


for item in dataset:
    code = load_java_code(item["file"])
    if code:
        codes.append(code)
        labels.append(item["label"])

print(f"Java files loaded: {len(codes)}")

# -------------------------------
# TF-IDF
# -------------------------------
vectorizer = TfidfVectorizer(
    max_features=5000,
    token_pattern=r"(?u)\b\w+\b"
)

X = vectorizer.fit_transform(codes)

# -------------------------------
# Save artifacts
# -------------------------------
np.save(FEATURES_PATH, X.toarray())
np.save(LABELS_PATH, np.array(labels))
joblib.dump(vectorizer, VECTORIZER_PATH)

print(f"Feature matrix shape: {X.shape}")
print("✅ Feature extraction completed successfully")
print("=== FEATURE EXTRACTION COMPLETED ===")
