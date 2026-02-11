
from tree_sitter import Parser, Language
import tree_sitter_java as java

# # =============================
# # AST SETUP (CORRECT)
# # =============================
JAVA_LANGUAGE = Language(java.language())

parser = Parser()
parser.language = JAVA_LANGUAGE


# # =============================
# # HELPERS
# # =============================
def parse_java(code: str):
    tree = parser.parse(bytes(code, "utf8"))
    return tree.root_node


def get_line_number(code: str, byte_pos: int):
    return code[:byte_pos].count("\n") + 1


# # =============================
# # 1️⃣ HARDCODED CREDENTIALS
# # =============================
def detect_hardcoded_credentials(code: str, root):
    sensitive_names = {
        "password", "passwd", "pwd",
        "secret", "apikey", "api_key",
        "token", "accesskey"
    }

    findings = []

    def walk(node):
        if node.type in ("field_declaration", "local_variable_declaration"):
            text = code[node.start_byte:node.end_byte].lower()

            if '"' in text:
                for name in sensitive_names:
                    if name in text:
                        findings.append({
                            "type": "Hardcoded Credentials",
                            "severity": "CRITICAL",
                            "line": get_line_number(code, node.start_byte),
                            "reason": "Sensitive credential hardcoded in source code"
                        })
                        break

        for child in node.children:
            walk(child)

    walk(root)
    return findings


# # =============================
# # 2️⃣ SQL INJECTION
# # =============================
tainted_vars = set()

    
def detect_sql_injection(code: str, root):
    findings = []

    def walk(node):
        # only check method calls
        if node.type == "method_invocation":

            # ✅ FIX → define text FIRST
            text = code[node.start_byte:node.end_byte]

            if (
                "executeQuery" in text
                or "executeUpdate" in text
                or "prepareStatement" in text
            ):
                # detect string concatenation
                if "+" in text:
                    line_no = get_line_number(code, node.start_byte)

                    findings.append({
                        "type": "SQL Injection",
                        "severity": "HIGH",
                        "line": line_no,
                        "snippet": code.splitlines()[line_no - 1].strip(),
                        "reason": "SQL query built using string concatenation"
                    })

        for child in node.children:
            walk(child)

    walk(root)
    return findings

    #findings = []

    # def walk(node):
    #     if node.type == "variable_declarator":
    #       text = code[node.start_byte:node.end_byte]
    #     if "+" in text and "select" in text.lower():
    #        name_node = node.child_by_field_name("name")
    #        if name_node:
    #            var_name = code[name_node.start_byte:name_node.end_byte]
    #            tainted_vars.add(var_name)

      
    #     if node.type == "method_invocation":
    #        text = code[node.start_byte:node.end_byte]

    # if (
    #     "executeQuery" in text
    #     or "executeUpdate" in text
    #     or "prepareStatement" in text
    # ):
    #     # Case 1: inline concatenation
    #     if "+" in text:
    #         findings.append({
    #             "type": "SQL Injection",
    #             "severity": "HIGH",
    #             "line": get_line_number(code, node.start_byte),
    #             "reason": "SQL query built using string concatenation"
    #         })

    #     # Case 2: tainted variable passed
    #     for var in tainted_vars:
    #         if var in text:
    #             findings.append({
    #                 "type": "SQL Injection",
    #                 "severity": "HIGH",
    #                 "line": get_line_number(code, node.start_byte),
    #                 "reason": f"Tainted SQL variable '{var}' used in query execution"
    #             })


    #     for child in node.children:
    #         walk(child)

    # walk(root)
    # return findings


# # =============================
# # 3️⃣ COMMAND INJECTION
# # =============================
def detect_command_injection(code: str, root):
    findings = []

    def walk(node):
        if node.type == "method_invocation":
            text = code[node.start_byte:node.end_byte]

            if "Runtime.getRuntime().exec" in text or "exec(" in text:
                findings.append({
                    "type": "Command Injection",
                    "severity": "CRITICAL",
                    "line": get_line_number(code, node.start_byte),
                  
                    "reason": "Runtime.exec() used to execute system command"
                })

            if "ProcessBuilder" in text:
                findings.append({
                    "type": "Command Injection",
                    "severity": "CRITICAL",
                    "line": get_line_number(code, node.start_byte),
                    
                    "reason": "ProcessBuilder used to execute system command"
                })

        for child in node.children:
            walk(child)

    walk(root)
    return findings


# # =============================
# # 4️⃣ INSECURE DESERIALIZATION
# # =============================
def detect_insecure_deserialization(code: str, root):
    findings = []

    def walk(node):
        if node.type == "class_instance_creation_expression":
            text = code[node.start_byte:node.end_byte]

            if "ObjectInputStream" in text:
                findings.append({
                    "type": "Insecure Deserialization",
                    "severity": "HIGH",
                    "line": get_line_number(code, node.start_byte),
                    "reason": "ObjectInputStream used (possible RCE)"
                })

        for child in node.children:
            walk(child)

    walk(root)
    return findings


# # =============================
# # 5️⃣ PATH TRAVERSAL (FIXED)
# # =============================
def detect_path_traversal(code: str, root):
    findings = []

    def walk(node):
        if node.type == "class_instance_creation_expression":
            text = code[node.start_byte:node.end_byte]

            # new File(userInput) OR new File(base + userInput)
            if "File(" in text and ("+" in text or "getParameter" in text):
                findings.append({
                    "type": "Path Traversal",
                    "severity": "HIGH",
                    "line": get_line_number(code, node.start_byte),
                    "reason": "File path constructed using user-controlled input"
                })

        for child in node.children:
            walk(child)

    walk(root)
    return findings


# # =============================
# # 🔥 MASTER AST SCANNER
# # =============================
def run_ast_security_checks(code: str):
    root = parse_java(code)
    findings = []

    findings += detect_hardcoded_credentials(code, root)
    findings += detect_sql_injection(code, root)
    findings += detect_command_injection(code, root)
    findings += detect_insecure_deserialization(code, root)
    findings += detect_path_traversal(code, root)

    return findings

