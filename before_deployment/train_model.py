import json
import os
import joblib
import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

print("=== MODEL TRAINING STARTED ===")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATASET_PATH = os.path.join(BASE_DIR, "final_dataset.json")
FEATURES_PATH = os.path.join(BASE_DIR, "features.npy")
LABELS_PATH = os.path.join(BASE_DIR, "labels.npy")

# -------------------------------
# Load features & labels
# -------------------------------
X = np.load(FEATURES_PATH)
y = np.load(LABELS_PATH)

# -------------------------------
# Train-test split
# -------------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# -------------------------------
# Train model
# -------------------------------
model = LogisticRegression(max_iter=1000)
model.fit(X_train, y_train)

# -------------------------------
# Evaluate
# -------------------------------
y_pred = model.predict(X_test)

print("\nAccuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n")
print(classification_report(y_test, y_pred))

# -------------------------------
# Save model + vectorizer
# -------------------------------
MODEL_DIR = os.path.join(BASE_DIR, "models")
os.makedirs(MODEL_DIR, exist_ok=True)

MODEL_PATH = os.path.join(MODEL_DIR, "java_vuln_model.joblib")
VECTORIZER_PATH = os.path.join(MODEL_DIR, "tfidf_vectorizer.joblib")

joblib.dump(model, MODEL_PATH)
joblib.dump(joblib.load(os.path.join(MODEL_DIR, "tfidf_vectorizer.joblib")), VECTORIZER_PATH)

print(f"\n✅ Model saved at: {MODEL_PATH}")
print(f"✅ Vectorizer saved at: {VECTORIZER_PATH}")

print("\n=== MODEL TRAINING COMPLETED ===")







# import os
# import joblib
# from sklearn.linear_model import LogisticRegression
# from sklearn.metrics import classification_report, accuracy_score

# print("=== MODEL TRAINING STARTED ===")

# BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

# X_train = joblib.load(os.path.join(BASE_DIR, "before_deployment", "X_train.pkl"))
# X_test = joblib.load(os.path.join(BASE_DIR, "before_deployment", "X_test.pkl"))
# y_train = joblib.load(os.path.join(BASE_DIR, "before_deployment", "y_train.pkl"))
# y_test = joblib.load(os.path.join(BASE_DIR, "before_deployment", "y_test.pkl"))

# # -----------------------------
# # Train Model
# # -----------------------------
# model = LogisticRegression(
#     max_iter=1000,
#     class_weight="balanced",
#     n_jobs=-1
# )

# model.fit(X_train, y_train)

# # -----------------------------
# # Evaluate Model
# # -----------------------------
# y_pred = model.predict(X_test)

# print("\nAccuracy:", accuracy_score(y_test, y_pred))
# print("\nClassification Report:\n")
# print(classification_report(y_test, y_pred))

# # -----------------------------
# # Save Model
# # -----------------------------
# joblib.dump(model, os.path.join(BASE_DIR, "before_deployment", "secure_code_model.pkl"))

# print("✅ Model trained and saved successfully")
# print("=== MODEL TRAINING COMPLETED ===")
