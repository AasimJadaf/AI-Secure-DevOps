import os
import xml.etree.ElementTree as ET
import json

print("=== SCRIPT STARTED ===")

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

RESULT_XML = os.path.join(
    BASE_DIR,
    "owasp-benchmark-java",
    "results",
    "Benchmark_1.2-findsecbugs-v1.4.6-122.xml"
)

JAVA_SRC_DIR = os.path.join(
    BASE_DIR,
    "owasp-benchmark-java",
    "src",
    "main",
    "java",
    "org",
    "owasp",
    "benchmark",
    "testcode"
)

SAFE_REPO = os.path.join(BASE_DIR, "safe-java")

OUTPUT_FILE = os.path.join(BASE_DIR, "before_deployment", "final_dataset.json")

print(f"Using XML file: {RESULT_XML}")
print(f"Scanning OWASP Java files in: {JAVA_SRC_DIR}")
print(f"Scanning SAFE Java files in: {SAFE_REPO}")

tree = ET.parse(RESULT_XML)
root = tree.getroot()

dataset = []
vulnerable_files = set()

# -----------------------------------------
# 1️⃣ OWASP vulnerable samples (label = 1)
# -----------------------------------------
for bug in root.findall(".//BugInstance"):
    category = bug.attrib.get("category", "UNKNOWN")
    priority = bug.attrib.get("priority", "0")

    source = bug.find(".//SourceLine")
    if source is not None:
        classname = source.attrib.get("classname", "")
        filename = classname.split(".")[-1] + ".java"

        vulnerable_files.add(filename)

        dataset.append({
            "file": filename,
            "tool": "findsecbugs",
            "vulnerability_type": category,
            "severity": priority,
            "label": 1
        })

# -----------------------------------------
# 2️⃣ OWASP safe files (rare)
# -----------------------------------------
for root_dir, _, files in os.walk(JAVA_SRC_DIR):
    for file in files:
        if file.endswith(".java") and file not in vulnerable_files:
            dataset.append({
                "file": file,
                "tool": "owasp_safe",
                "vulnerability_type": "NONE",
                "severity": "0",
                "label": 0
            })

# -----------------------------------------
# 3️⃣ Clean open-source SAFE repo (MAIN)
# -----------------------------------------
safe_count = 0
for root_dir, _, files in os.walk(SAFE_REPO):
    for file in files:
        if file.endswith(".java"):
            safe_count += 1
            dataset.append({
                "file": file,
                "tool": "clean_repo",
                "vulnerability_type": "NONE",
                "severity": "0",
                "label": 0
            })

print(f"Added SAFE repo files: {safe_count}")

# -----------------------------------------
# 4️⃣ Save dataset
# -----------------------------------------
with open(OUTPUT_FILE, "w", encoding="utf-8") as f:
    json.dump(dataset, f, indent=2)

print("✅ Dataset created")
print(f"Total samples: {len(dataset)}")
print(f"Vulnerable samples: {sum(1 for d in dataset if d['label'] == 1)}")
print(f"Safe samples: {sum(1 for d in dataset if d['label'] == 0)}")
