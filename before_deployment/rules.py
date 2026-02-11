import re

RULES = [
    {
        "name": "SQL Injection",
        "pattern": r"(Statement|executeQuery|execute)\s*\(.*\+.*\)",
        "severity": 30
    },
    {
        "name": "Command Injection",
        "pattern": r"Runtime\.getRuntime\(\)\.exec",
        "severity": 40
    },
    {
        "name": "XSS",
        "pattern": r"getWriter\(\)\.print\s*\(.*request\.getParameter",
        "severity": 25
    },
    {
        "name": "Hardcoded Password",
        "pattern": r"(password|passwd|pwd)\s*=\s*\".*\"",
        "severity": 20
    }
]

def run_rules(code):
    findings = []
    score = 0

    for rule in RULES:
        if re.search(rule["pattern"], code, re.IGNORECASE):
            findings.append(rule["name"])
            score += rule["severity"]

    return findings, score
