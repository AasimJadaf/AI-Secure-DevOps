

# import os
# import sys
# import joblib
# from ast_analysis import run_ast_security_checks

# # =============================
# # PATH CONFIG
# # =============================
# BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# MODEL_PATH = os.path.join(BASE_DIR, "before_deployment", "models", "java_vuln_model.joblib")
# VECTORIZER_PATH = os.path.join(BASE_DIR, "before_deployment", "models", "tfidf_vectorizer.joblib")

# # =============================
# # FOLDER SCANNER
# # =============================
# def scan_folder(path):
#     all_findings = []

#     for root, _, files in os.walk(path):
#         for file in files:
#             if file.endswith(".java"):
#                 file_path = os.path.join(root, file)

#                 with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
#                     code = f.read()

#                 findings = run_ast_security_checks(code)

#                 for fnd in findings:
#                     fnd["file"] = file_path

#                 all_findings.extend(findings)

#     return all_findings


# print("\n=== AI JAVA SECURITY SCANNER ===\n")

# # =============================
# # INPUT VALIDATION
# # =============================

# target_path = sys.argv[1]

# if os.path.isdir(target_path):
#     ast_findings = scan_folder(target_path)
# else:
#     with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
#         code = f.read()
#     ast_findings = run_ast_security_checks(code)

# # if len(sys.argv) < 2:
# #     print("❌ Please provide a Java file path")
# #     sys.exit(1)

# # file_path = sys.argv[1]

# # if not os.path.exists(file_path):
# #     print("❌ Java file not found")
# #     sys.exit(1)

# # print(f"📄 File: {file_path}\n")

# # =============================
# # READ SOURCE CODE (ONCE)
# # =============================
# with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
#     code = f.read()

# with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
#     source_lines = f.readlines()

# # =============================
# # LOAD ML ASSETS
# # =============================
# model = joblib.load(MODEL_PATH)
# vectorizer = joblib.load(VECTORIZER_PATH)

# # =============================
# # AST ANALYSIS (PRIMARY AUTHORITY)
# # =============================
# ast_findings = run_ast_security_checks(code)

# # Attach line snippets
# for finding in ast_findings:
#     line_no = finding.get("line")

#     if isinstance(line_no, int) and 1 <= line_no <= len(source_lines):
#         finding["snippet"] = source_lines[line_no - 1].strip()
#     else:
#         finding["snippet"] = "N/A"

# # =============================
# # ML ANALYSIS (RISK SIGNAL ONLY)
# # =============================
# X = vectorizer.transform([code])
# ml_risk = model.predict_proba(X)[0][1] * 100

# # =============================
# # VERDICT (AST OVERRIDES ML)
# # =============================
# if ast_findings:
#     print("🚨 CODE IS VULNERABLE\n")
# else:
#     print("✅ CODE IS SAFE\n")

# print(f"🛡️ ML Risk Confidence: {ml_risk:.2f}%\n")

# # =============================
# # AST OUTPUT
# # =============================
# if ast_findings:
#     print("🔎 AST Security Findings:\n")

#     for f in ast_findings:
#         print(f" • {f.get('type')} ({f.get('severity')})")
#         print(f"   ↳ Line {f.get('line')}: {f.get('snippet')}\n")

# # =============================
# # FINAL RISK SCORE (INFORMATIVE)
# # =============================
# final_risk = min(ml_risk + (len(ast_findings) * 30), 100)

# print(f"🔥 FINAL RISK SCORE: {final_risk:.2f}%")

# # =============================
# # CI/CD EXIT STATUS
# # =============================
# if len(ast_findings) > 0:
#     print("\n❌ Build failed — vulnerabilities detected")
#     sys.exit(1)
# else:
#     print("\n✅ Build safe")
#     sys.exit(0)

import os
import sys
import joblib
from ast_analysis import run_ast_security_checks

# ==========================================
# PATH CONFIG
# ==========================================
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

MODEL_PATH = os.path.join(BASE_DIR, "before_deployment", "models", "java_vuln_model.joblib")
VECTORIZER_PATH = os.path.join(BASE_DIR, "before_deployment", "models", "tfidf_vectorizer.joblib")


# ==========================================
# LOAD ML ONCE (Phase 2 improvement)
# ==========================================
model = joblib.load(MODEL_PATH)
vectorizer = joblib.load(VECTORIZER_PATH)


# ==========================================
# CORE SCAN FUNCTION (single file)
# ==========================================
def scan_file(file_path):
    findings = []

    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        code = f.read()

    source_lines = code.splitlines()

    # ---------- AST (PRIMARY) ----------
    ast_findings = run_ast_security_checks(code)

    for fnd in ast_findings:
        line_no = fnd.get("line")

        if isinstance(line_no, int) and 1 <= line_no <= len(source_lines):
            snippet = source_lines[line_no - 1].strip()
        else:
            snippet = "N/A"

        fnd["file"] = file_path
        fnd["snippet"] = snippet

    # ---------- ML (RISK SIGNAL ONLY) ----------
    X = vectorizer.transform([code])
    ml_risk = model.predict_proba(X)[0][1] * 100

    return ast_findings, ml_risk


# ==========================================
# FOLDER SCANNER
# ==========================================
def scan_folder(path):
    all_results = []

    for root, _, files in os.walk(path):
        for file in files:
            if file.endswith(".java"):
                file_path = os.path.join(root, file)
                ast, risk = scan_file(file_path)
                all_results.append((file_path, ast, risk))

    return all_results


# ==========================================
# MAIN
# ==========================================
print("\n=== AI JAVA SECURITY SCANNER (Phase 2) ===\n")

if len(sys.argv) < 2:
    print("❌ Usage: python scan_java.py <file_or_folder>")
    sys.exit(1)

target_path = sys.argv[1]


# ==========================================
# COLLECT RESULTS
# ==========================================
results = []

if os.path.isdir(target_path):
    results = scan_folder(target_path)
else:
    ast, risk = scan_file(target_path)
    results.append((target_path, ast, risk))


# ==========================================
# OUTPUT
# ==========================================
total_findings = 0

for file_path, ast_findings, ml_risk in results:

    print(f"\n📄 File: {file_path}")

    if ast_findings:
        print("🚨 CODE IS VULNERABLE\n")
    else:
        print("✅ CODE IS SAFE\n")

    print(f"🛡️ ML Risk Confidence: {ml_risk:.2f}%\n")

    if ast_findings:
        print("🔎 AST Security Findings:\n")

        for f in ast_findings:
            print(f" • {f.get('type')} ({f.get('severity')})")
            print(f"   ↳ Line {f.get('line')}: {f.get('snippet')}\n")

    final_risk = min(ml_risk + (len(ast_findings) * 30), 100)
    print(f"🔥 FINAL RISK SCORE: {final_risk:.2f}%")

    total_findings += len(ast_findings)


# ==========================================
# CI/CD EXIT STATUS
# ==========================================
if total_findings > 0:
    print("\n❌ Build failed — vulnerabilities detected")
    sys.exit(1)
else:
    print("\n✅ Build safe")
    sys.exit(0)
