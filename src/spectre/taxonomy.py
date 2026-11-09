"""Security taxonomy: taint sources, dangerous sinks, and the CWE map.

These tables are the pre-loaded "common vulnerabilities" the blue team checks a
codebase for. They are data, not code, so the learning loop can extend them at
runtime by appending to knowledge/signatures.jsonl.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Taint sources - places attacker-controlled data enters the process.
# key -> (cwe_context, human label)
# ---------------------------------------------------------------------------
SOURCES: dict[str, str] = {
    # Flask / generic WSGI
    "request.args": "http-query",
    "request.form": "http-body",
    "request.json": "http-body",
    "request.data": "http-body",
    "request.values": "http-query",
    "request.files": "http-upload",
    "request.headers": "http-header",
    "request.cookies": "http-cookie",
    "request.get_json": "http-body",
    "request.view_args": "http-path",
    # Django
    "request.GET": "http-query",
    "request.POST": "http-body",
    "request.META": "http-header",
    "request.COOKIES": "http-cookie",
    "request.body": "http-body",
    # FastAPI / Starlette
    "request.query_params": "http-query",
    "request.path_params": "http-path",
    "await request.json": "http-body",
    # Process / environment
    "input": "stdin",
    "sys.argv": "cli-arg",
    "os.environ": "environment",
    "os.environ.get": "environment",
    "os.getenv": "environment",
    # Files and network reads
    "open": "file",
    "socket.recv": "network",
    "requests.get": "network",
    "urllib.request.urlopen": "network",
    "json.load": "file",
    "yaml.safe_load": "file",
}

# ---------------------------------------------------------------------------
# Sinks - dangerous operations. (call-name fragment) -> (cwe, title, severity)
# ---------------------------------------------------------------------------
SINKS: dict[str, dict] = {
    # --- Injection ---------------------------------------------------------
    "os.system": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "os.popen": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "subprocess.call": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "subprocess.run": {"cwe": "CWE-78", "title": "OS command injection", "sev": "high"},
    "subprocess.Popen": {"cwe": "CWE-78", "title": "OS command injection", "sev": "high"},
    "subprocess.check_output": {"cwe": "CWE-78", "title": "OS command injection", "sev": "high"},
    "commands.getoutput": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "eval": {"cwe": "CWE-95", "title": "Code injection via eval()", "sev": "critical"},
    "exec": {"cwe": "CWE-95", "title": "Code injection via exec()", "sev": "critical"},
    "compile": {"cwe": "CWE-95", "title": "Code injection via compile()", "sev": "high"},
    "__import__": {"cwe": "CWE-95", "title": "Dynamic import", "sev": "high"},
    "cursor.execute": {"cwe": "CWE-89", "title": "SQL injection", "sev": "critical"},
    "cursor.executemany": {"cwe": "CWE-89", "title": "SQL injection", "sev": "critical"},
    "session.execute": {"cwe": "CWE-89", "title": "SQL injection (SQLAlchemy raw)", "sev": "critical"},
    "render_template_string": {"cwe": "CWE-1336", "title": "Server-side template injection", "sev": "critical"},
    "Template(": {"cwe": "CWE-1336", "title": "Server-side template injection", "sev": "high"},
    "ldap3.Search": {"cwe": "CWE-90", "title": "LDAP injection", "sev": "high"},
    # --- Deserialisation ---------------------------------------------------
    "pickle.load": {"cwe": "CWE-502", "title": "Insecure deserialisation (pickle)", "sev": "critical"},
    "pickle.loads": {"cwe": "CWE-502", "title": "Insecure deserialisation (pickle)", "sev": "critical"},
    "cPickle.load": {"cwe": "CWE-502", "title": "Insecure deserialisation (pickle)", "sev": "critical"},
    "yaml.load": {"cwe": "CWE-502", "title": "Insecure deserialisation (yaml.load)", "sev": "high"},
    "marshal.loads": {"cwe": "CWE-502", "title": "Insecure deserialisation (marshal)", "sev": "high"},
    "shelve.open": {"cwe": "CWE-502", "title": "Insecure deserialisation (shelve)", "sev": "high"},
    "jsonpickle.decode": {"cwe": "CWE-502", "title": "Insecure deserialisation", "sev": "high"},
    # --- Path / file -------------------------------------------------------
    "open": {"cwe": "CWE-22", "title": "Path traversal", "sev": "high"},
    "os.path.join": {"cwe": "CWE-22", "title": "Path traversal via join", "sev": "medium"},
    "shutil.copyfile": {"cwe": "CWE-22", "title": "Path traversal", "sev": "medium"},
    "send_file": {"cwe": "CWE-22", "title": "Path traversal / arbitrary file read", "sev": "high"},
    "send_from_directory": {"cwe": "CWE-22", "title": "Path traversal", "sev": "medium"},
    "os.remove": {"cwe": "CWE-22", "title": "Arbitrary file deletion", "sev": "high"},
    "os.unlink": {"cwe": "CWE-22", "title": "Arbitrary file deletion", "sev": "high"},
    "tempfile.mktemp": {"cwe": "CWE-377", "title": "Insecure temporary file", "sev": "medium"},
    # --- SSRF / redirect ---------------------------------------------------
    "requests.get": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "requests.post": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "urllib.request.urlopen": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "httpx.get": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "redirect": {"cwe": "CWE-601", "title": "Open redirect", "sev": "medium"},
    # --- Crypto ------------------------------------------------------------
    "md5": {"cwe": "CWE-327", "title": "Broken cryptographic hash (MD5)", "sev": "high"},
    "sha1": {"cwe": "CWE-327", "title": "Broken cryptographic hash (SHA-1)", "sev": "medium"},
    "DES.new": {"cwe": "CWE-327", "title": "Weak cipher (DES)", "sev": "high"},
    "ARC4": {"cwe": "CWE-327", "title": "Weak cipher (RC4)", "sev": "high"},
    "ECB": {"cwe": "CWE-327", "title": "Weak cipher mode (ECB)", "sev": "high"},
    "random.random": {"cwe": "CWE-338", "title": "Insecure PRNG for security value", "sev": "medium"},
    "random.randint": {"cwe": "CWE-338", "title": "Insecure PRNG for security value", "sev": "medium"},
    "random.choice": {"cwe": "CWE-338", "title": "Insecure PRNG for security value", "sev": "medium"},
    # --- Auth / access control --------------------------------------------
    "check_password_hash": {"cwe": "CWE-287", "title": "Authentication check", "sev": "info"},
    "jwt.decode": {"cwe": "CWE-347", "title": "JWT verification", "sev": "medium"},
    "verify_signature": {"cwe": "CWE-347", "title": "Disabled JWT signature verification", "sev": "critical"},
    # --- Output encoding ---------------------------------------------------
    "Markup": {"cwe": "CWE-79", "title": "Reflected XSS via safe markup", "sev": "high"},
    "mark_safe": {"cwe": "CWE-79", "title": "Reflected XSS via mark_safe", "sev": "high"},
    "|safe": {"cwe": "CWE-79", "title": "XSS via |safe filter", "sev": "high"},
    "innerHTML": {"cwe": "CWE-79", "title": "DOM XSS", "sev": "high"},
}

# ---------------------------------------------------------------------------
# Sanitisers - presence between source and sink downgrades or clears a finding.
# ---------------------------------------------------------------------------
SANITIZERS: dict[str, set[str]] = {
    "CWE-89": {"parameterize", "bindparam", "escape_string", "quote_ident"},
    "CWE-78": {"shlex.quote", "shlex.split", "shell=False"},
    "CWE-22": {"secure_filename", "os.path.basename", "realpath", "abspath", "is_relative_to"},
    "CWE-79": {"escape", "bleach.clean", "html.escape", "autoescape", "quote"},
    "CWE-918": {"urlparse", "is_allowed_host", "validate_url"},
    "CWE-601": {"urlparse", "is_safe_url", "url_has_allowed_host_and_scheme"},
    "CWE-1336": {"escape", "SandboxedEnvironment"},
    "CWE-502": {"yaml.safe_load", "SafeLoader", "hmac.compare_digest"},
}

# Markers that mean a string passed to a sink is a literal, not attacker data.
SAFE_LITERAL_HINTS = ("SELECT", "INSERT", "UPDATE")

# ---------------------------------------------------------------------------
# Entrypoint detection - decorators that expose a symbol to the outside world.
# ---------------------------------------------------------------------------
HTTP_DECORATORS = (
    "route", "get", "post", "put", "patch", "delete", "head", "options",
    "api_view", "csrf_exempt", "app.route", "bp.route",
)
AUTH_DECORATORS = (
    "login_required", "requires_auth", "auth_required", "jwt_required",
    "permission_required", "requires_roles", "staff_member_required",
    "authenticated", "check_permission", "authorize",
)

# ---------------------------------------------------------------------------
# Hardcoded-secret patterns (CWE-798).
# ---------------------------------------------------------------------------
SECRET_ASSIGN_RE = (
    r"(?i)\b(password|passwd|pwd|secret|secret_key|api_key|apikey|access_key|"
    r"auth_token|token|private_key|client_secret|db_url|database_url|dsn)\b"
    r"\s*[:=]\s*['\"][^'\"]{6,}['\"]"
)
SECRET_LITERAL_VALUES = {
    "changeme", "password", "secret", "admin", "test", "dev", "development",
    "your-secret-key", "hardcoded", "123456", "hunter2", "changeme!", "x", "none",
}

# ---------------------------------------------------------------------------
# Insecure configuration (CWE-16).
# ---------------------------------------------------------------------------
INSECURE_CONFIG = {
    "DEBUG = True": ("CWE-489", "Debug mode enabled in production", "medium"),
    "debug=True": ("CWE-489", "Debug mode enabled in production", "medium"),
    "CORS_ORIGIN_ALLOW_ALL": ("CWE-942", "Permissive CORS policy", "medium"),
    "allow_origins=[\"*\"]": ("CWE-942", "Permissive CORS policy", "medium"),
    "ALLOW_ALL_ORIGINS": ("CWE-942", "Permissive CORS policy", "medium"),
    "SSL_VERIFY = False": ("CWE-295", "TLS certificate validation disabled", "high"),
    "verify=False": ("CWE-295", "TLS certificate validation disabled", "high"),
    "CERT_NONE": ("CWE-295", "TLS certificate validation disabled", "high"),
    "SESSION_COOKIE_SECURE = False": ("CWE-614", "Session cookie without Secure flag", "medium"),
    "SESSION_COOKIE_HTTPONLY = False": ("CWE-1004", "Session cookie without HttpOnly", "medium"),
}

# CWE -> default exploit technique names used by the red team arsenal.
CWE_TECHNIQUES: dict[str, list[str]] = {
    "CWE-78": ["shell-metachar", "argument-injection", "backtick-substitution"],
    "CWE-89": ["union-select", "boolean-blind", "stacked-queries", "auth-bypass-comment"],
    "CWE-95": ["direct-eval", "attribute-walk", "import-smuggling"],
    "CWE-502": ["pickle-rce", "yaml-python-object", "reduce-chain"],
    "CWE-22": ["dotdot-traversal", "absolute-path", "encoded-traversal", "symlink"],
    "CWE-79": ["script-tag", "attribute-breakout", "javascript-uri"],
    "CWE-918": ["metadata-endpoint", "localhost-port-scan", "dns-rebinding"],
    "CWE-601": ["external-redirect", "javascript-scheme", "open-redirect-chain"],
    "CWE-1336": ["jinja2-rce", "class-mro-walk", "config-object-leak"],
    "CWE-327": ["hash-collision", "rainbow-lookup", "length-extension"],
    "CWE-338": ["prng-prediction", "seed-bruteforce"],
    "CWE-347": ["jwt-none-alg", "alg-confusion", "key-confusion"],
    "CWE-798": ["credential-reuse", "secret-exfil"],
    "CWE-862": ["direct-object-access", "unauth-route-call"],
    "CWE-639": ["idor-param-swap", "tenant-crossover"],
    "CWE-489": ["debug-console-rce", "traceback-leak"],
    "CWE-942": ["cross-origin-read"],
    "CWE-295": ["mitm-intercept"],
    "CWE-377": ["tempfile-race", "symlink-swap"],
}
