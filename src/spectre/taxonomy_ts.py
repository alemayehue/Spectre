"""Security taxonomy for TypeScript / JavaScript (Node, Next.js App Router, Supabase).

The JavaScript analogue of `taxonomy.py`. Same shape - sources, sinks, controls, CWE map -
so the blue team, red team, and learning loop work unchanged on top of either language.

Grounded in the App Router model: a page or route handler receives `params` /
`searchParams` / a `Request`, and those are where attacker-controlled data enters.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Taint sources. Matched as substrings of an expression, so `params.id` and
# `await params` destructuring both resolve.
# ---------------------------------------------------------------------------
SOURCES: dict[str, str] = {
    # Next.js App Router
    "params": "route-param",
    "searchParams": "http-query",
    "request.nextUrl.searchParams": "http-query",
    "req.nextUrl.searchParams": "http-query",
    "nextUrl.searchParams": "http-query",
    "nextUrl.pathname": "http-path",
    "cookies()": "http-cookie",
    "headers()": "http-header",
    "draftMode()": "http-header",
    # Node / Express-style
    "req.query": "http-query",
    "req.body": "http-body",
    "req.params": "route-param",
    "req.headers": "http-header",
    "req.cookies": "http-cookie",
    "req.url": "http-query",
    "request.query": "http-query",
    "request.body": "http-body",
    "request.url": "http-query",
    "req.json()": "http-body",
    "request.json()": "http-body",
    "request.text()": "http-body",
    "formData.get": "http-body",
    "request.formData()": "http-body",
    # Browser / client
    "window.location": "http-query",
    "location.search": "http-query",
    "location.hash": "http-query",
    "location.href": "http-query",
    "useSearchParams": "http-query",
    "useParams": "route-param",
    "localStorage.getItem": "http-cookie",
    "sessionStorage.getItem": "http-cookie",
    "document.cookie": "http-cookie",
    "postMessage": "http-body",
    # Environment / process
    "process.env": "environment",
    "process.argv": "cli-arg",
    "process.stdin": "stdin",
    # Decoding wrappers propagate taint rather than removing it
    "decodeURIComponent": "decoded",
    "decodeURI": "decoded",
    "Buffer.from": "decoded",
    "atob": "decoded",
}

# ---------------------------------------------------------------------------
# Sinks. Key -> (cwe, title, severity).
# ---------------------------------------------------------------------------
SINKS: dict[str, dict] = {
    # --- Command / code injection -----------------------------------------
    "child_process.exec": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "child_process.execSync": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "exec": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "execSync": {"cwe": "CWE-78", "title": "OS command injection", "sev": "critical"},
    "execFile": {"cwe": "CWE-78", "title": "OS command injection", "sev": "high"},
    "execFileSync": {"cwe": "CWE-78", "title": "OS command injection", "sev": "high"},
    "spawn": {"cwe": "CWE-78", "title": "Argument injection via spawn", "sev": "high"},
    "spawnSync": {"cwe": "CWE-78", "title": "Argument injection via spawn", "sev": "high"},
    "eval": {"cwe": "CWE-95", "title": "Code injection via eval()", "sev": "critical"},
    "Function": {"cwe": "CWE-95", "title": "Code injection via new Function()", "sev": "critical"},
    "vm.runInNewContext": {"cwe": "CWE-95", "title": "Code injection via vm", "sev": "critical"},
    "vm.runInThisContext": {"cwe": "CWE-95", "title": "Code injection via vm", "sev": "critical"},
    "vm.compileFunction": {"cwe": "CWE-95", "title": "Code injection via vm", "sev": "critical"},
    "setTimeout": {"cwe": "CWE-95", "title": "Code injection via string setTimeout", "sev": "high"},
    "setInterval": {"cwe": "CWE-95", "title": "Code injection via string setInterval", "sev": "high"},
    # --- SQL / NoSQL injection --------------------------------------------
    "$queryRawUnsafe": {"cwe": "CWE-89", "title": "Prisma raw SQL injection", "sev": "critical"},
    "$executeRawUnsafe": {"cwe": "CWE-89", "title": "Prisma raw SQL injection", "sev": "critical"},
    "$queryRaw": {"cwe": "CWE-89", "title": "Prisma raw SQL", "sev": "high"},
    "$executeRaw": {"cwe": "CWE-89", "title": "Prisma raw SQL", "sev": "high"},
    "db.query": {"cwe": "CWE-89", "title": "SQL injection", "sev": "critical"},
    "pool.query": {"cwe": "CWE-89", "title": "SQL injection", "sev": "critical"},
    "client.query": {"cwe": "CWE-89", "title": "SQL injection", "sev": "critical"},
    "sequelize.query": {"cwe": "CWE-89", "title": "SQL injection", "sev": "critical"},
    "knex.raw": {"cwe": "CWE-89", "title": "SQL injection via knex.raw", "sev": "critical"},
    "raw": {"cwe": "CWE-89", "title": "Raw query", "sev": "high"},
    "supabase.rpc": {"cwe": "CWE-89", "title": "Supabase RPC injection", "sev": "high"},
    "rpc": {"cwe": "CWE-89", "title": "RPC call with attacker-controlled name/args", "sev": "high"},
    "or": {"cwe": "CWE-89", "title": "Supabase filter-string injection", "sev": "high"},
    "filter": {"cwe": "CWE-89", "title": "Supabase filter-string injection", "sev": "medium"},
    "in": {"cwe": "CWE-89", "title": "Supabase filter-string injection", "sev": "medium"},
    # --- Path traversal / arbitrary file access ----------------------------
    "readFile": {"cwe": "CWE-22", "title": "Path traversal (async read)", "sev": "high"},
    "readFileSync": {"cwe": "CWE-22", "title": "Path traversal", "sev": "high"},
    "createReadStream": {"cwe": "CWE-22", "title": "Path traversal (stream)", "sev": "high"},
    "writeFile": {"cwe": "CWE-22", "title": "Arbitrary file write", "sev": "critical"},
    "writeFileSync": {"cwe": "CWE-22", "title": "Arbitrary file write", "sev": "critical"},
    "appendFile": {"cwe": "CWE-22", "title": "Arbitrary file write", "sev": "high"},
    "unlink": {"cwe": "CWE-22", "title": "Arbitrary file deletion", "sev": "high"},
    "unlinkSync": {"cwe": "CWE-22", "title": "Arbitrary file deletion", "sev": "high"},
    "rm": {"cwe": "CWE-22", "title": "Arbitrary file deletion", "sev": "critical"},
    "rmSync": {"cwe": "CWE-22", "title": "Arbitrary file deletion", "sev": "critical"},
    "mkdir": {"cwe": "CWE-22", "title": "Arbitrary directory creation", "sev": "medium"},
    "copyFile": {"cwe": "CWE-22", "title": "Arbitrary file copy", "sev": "high"},
    "rename": {"cwe": "CWE-22", "title": "Arbitrary file move", "sev": "high"},
    "sendFile": {"cwe": "CWE-22", "title": "Path traversal via sendFile", "sev": "high"},
    # path.join / path.resolve are deliberately NOT sinks: they only compute a string.
    # Treating them as sinks fires before any confinement check appears in the prefix, so
    # the canonical `resolve` + `startsWith` guard is never seen and safe code is flagged.
    # The filesystem call that consumes the result is the real sink.
    # --- SSRF --------------------------------------------------------------
    "fetch": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "axios.get": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "axios.post": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "axios": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "got": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "http.get": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "https.get": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "http.request": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    "undici.request": {"cwe": "CWE-918", "title": "Server-side request forgery", "sev": "high"},
    # --- XSS ---------------------------------------------------------------
    "dangerouslySetInnerHTML": {"cwe": "CWE-79", "title": "DOM XSS via dangerouslySetInnerHTML",
                                "sev": "critical"},
    "innerHTML": {"cwe": "CWE-79", "title": "DOM XSS via innerHTML", "sev": "high"},
    "outerHTML": {"cwe": "CWE-79", "title": "DOM XSS via outerHTML", "sev": "high"},
    "document.write": {"cwe": "CWE-79", "title": "DOM XSS via document.write", "sev": "high"},
    "insertAdjacentHTML": {"cwe": "CWE-79", "title": "DOM XSS via insertAdjacentHTML", "sev": "high"},
    "vue-html": {"cwe": "CWE-79", "title": "XSS via v-html", "sev": "high"},
    # --- Open redirect -----------------------------------------------------
    "redirect": {"cwe": "CWE-601", "title": "Open redirect", "sev": "medium"},
    "res.redirect": {"cwe": "CWE-601", "title": "Open redirect", "sev": "medium"},
    "NextResponse.redirect": {"cwe": "CWE-601", "title": "Open redirect", "sev": "medium"},
    "permanentRedirect": {"cwe": "CWE-601", "title": "Open redirect", "sev": "medium"},
    # --- Deserialisation / prototype pollution ------------------------------
    "deserialize": {"cwe": "CWE-502", "title": "Insecure deserialisation", "sev": "critical"},
    "node-serialize": {"cwe": "CWE-502", "title": "Insecure deserialisation", "sev": "critical"},
    "unserialize": {"cwe": "CWE-502", "title": "Insecure deserialisation", "sev": "critical"},
    "Object.assign": {"cwe": "CWE-1321", "title": "Prototype pollution via Object.assign",
                      "sev": "high"},
    "_.merge": {"cwe": "CWE-1321", "title": "Prototype pollution via deep merge", "sev": "high"},
    "merge": {"cwe": "CWE-1321", "title": "Prototype pollution via deep merge", "sev": "high"},
    "defaultsDeep": {"cwe": "CWE-1321", "title": "Prototype pollution via defaultsDeep",
                     "sev": "high"},
    # --- Crypto ------------------------------------------------------------
    "createHash": {"cwe": "CWE-327", "title": "Weak cryptographic hash", "sev": "high"},
    "createCipher": {"cwe": "CWE-327", "title": "Deprecated cipher", "sev": "high"},
    "createDecipher": {"cwe": "CWE-327", "title": "Deprecated decipher", "sev": "high"},
    "Math.random": {"cwe": "CWE-338", "title": "Insecure PRNG for a security value", "sev": "medium"},
    "random": {"cwe": "CWE-338", "title": "Insecure PRNG for a security value", "sev": "medium"},
    # --- Auth / verification -----------------------------------------------
    "jwt.verify": {"cwe": "CWE-347", "title": "JWT verification", "sev": "medium"},
    "jwt.decode": {"cwe": "CWE-347", "title": "JWT decoded without verification", "sev": "high"},
    "compare": {"cwe": "CWE-208", "title": "Non-constant-time comparison", "sev": "medium"},
}

# ---------------------------------------------------------------------------
# Controls. Strong controls neutralise the class outright; partial ones only
# lower confidence and are worth a model's opinion.
# ---------------------------------------------------------------------------
STRONG_CONTROLS: dict[str, set[str]] = {
    "CWE-89": {"prisma-tagged-template", "parameterized-query", "allowlist-guard"},
    "CWE-78": {"argv-array", "allowlist-guard"},
    "CWE-22": {"allowlist-guard", "path-confined", "basename-only"},
    "CWE-918": {"host-allowlist", "allowlist-guard"},
    "CWE-601": {"host-allowlist", "scheme-or-host-checked", "allowlist-guard"},
    "CWE-79": {"allowlist-guard"},
    "CWE-95": {"allowlist-guard"},
    "CWE-502": {"allowlist-guard"},
    "CWE-1321": {"schema-validated", "allowlist-guard"},
    "CWE-347": {"algorithms-pinned"},
}

# A schema validation that actually gates the value is the strongest control in
# TypeScript land, and applies to every injection class.
_SCHEMA_CWES = {
    "CWE-89", "CWE-78", "CWE-22", "CWE-918", "CWE-601", "CWE-79",
    "CWE-95", "CWE-502", "CWE-1321", "CWE-862",
}
for _cwe in _SCHEMA_CWES:
    STRONG_CONTROLS.setdefault(_cwe, set()).add("schema-validated")

PARTIAL_CONTROLS: set[str] = {
    "type-checked", "numeric-coerced", "length-validation", "regex-validation",
    "encoded", "prefix-check", "timeout", "non-empty-check",
}

# ---------------------------------------------------------------------------
# Entrypoint detection for the Next.js App Router and common server frameworks.
# ---------------------------------------------------------------------------
# Exported HTTP verbs in `app/**/route.ts` are handlers.
HTTP_VERB_EXPORTS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
# `page.tsx` / `layout.tsx` default exports receive params/searchParams.
PAGE_FILENAMES = {"page.tsx", "page.ts", "page.jsx", "page.js",
                  "layout.tsx", "layout.ts", "template.tsx", "not-found.tsx",
                  "error.tsx", "loading.tsx", "default.tsx"}
ROUTE_FILENAMES = {"route.ts", "route.tsx", "route.js", "route.jsx"}

AUTH_GUARD_PATTERNS = (
    "getSession", "getServerSession", "auth()", "requireAuth", "requireUser",
    "withAuth", "isAuthenticated", "verifyToken", "authenticate", "authorize",
    "getCurrentUser", "currentUser", "checkPermission", "hasPermission",
    "session.user", "user?.id", "userId", "cookies().get('session')",
)

# ---------------------------------------------------------------------------
# Hardcoded secrets.
# ---------------------------------------------------------------------------
SECRET_ASSIGN_PATTERNS = (
    r"""(?i)\b(?:const|let|var)\s+(?:[A-Za-z0-9_$]*(?:password|passwd|pwd|secret|"""
    r"""secret_?key|api_?key|apikey|access_?key|auth_?token|token|private_?key|"""
    r"""client_?secret|db_?url|database_?url|dsn|signing_?key|encryption_?key)"""
    r"""[A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*['"`]([^'"`]{6,})['"`]""",
    r"""(?i)\b(?:[A-Za-z0-9_$]*(?:password|secret|api_?key|apikey|token|private_?key|"""
    r"""client_?secret)[A-Za-z0-9_$]*)\s*:\s*['"`]([^'"`]{6,})['"`]""",
)
SECRET_LITERAL_VALUES = {
    "changeme", "password", "secret", "admin", "test", "dev", "development",
    "your-secret-key", "hardcoded", "123456", "hunter2", "changeme!", "x", "none",
    "example", "placeholder", "dummy", "todo", "fixme",
}
# Values that are clearly env lookups or interpolation, not literals.
SECRET_SAFE_PREFIXES = ("process.env", "${", "await ", "getSecret", "vault.")

# ---------------------------------------------------------------------------
# Insecure configuration.
# ---------------------------------------------------------------------------
INSECURE_CONFIG: dict[str, tuple[str, str, str]] = {
    "NODE_TLS_REJECT_UNAUTHORIZED": ("CWE-295", "TLS certificate validation disabled", "high"),
    "rejectUnauthorized: false": ("CWE-295", "TLS certificate validation disabled", "high"),
    "rejectUnauthorized:false": ("CWE-295", "TLS certificate validation disabled", "high"),
    "algorithms: ['none']": ("CWE-347", "JWT 'none' algorithm accepted", "critical"),
    "algorithms: [\"none\"]": ("CWE-347", "JWT 'none' algorithm accepted", "critical"),
    "verify: false": ("CWE-347", "Signature verification disabled", "critical"),
    "NODE_ENV = 'development'": ("CWE-489", "Development mode forced", "low"),
    "dangerouslyAllowBrowser": ("CWE-749", "Server-side client exposed to the browser", "high"),
    "SUPABASE_SERVICE_ROLE": ("CWE-522", "Service-role key referenced in app code", "high"),
    "service_role": ("CWE-522", "Service-role key referenced in app code", "high"),
}

# CWE -> default techniques used by the red team arsenal.
CWE_TECHNIQUES: dict[str, list[str]] = {
    "CWE-78": ["shell-metachar", "backtick-substitution", "subshell-substitution",
               "argument-injection"],
    "CWE-89": ["union-select", "boolean-blind", "stacked-queries", "filter-string-injection",
               "identifier-injection"],
    "CWE-95": ["direct-eval", "constructor-walk", "prototype-chain-rce"],
    "CWE-502": ["node-serialize-rce", "json-proto-pollution"],
    "CWE-22": ["dotdot-traversal", "encoded-traversal", "absolute-path", "null-byte",
               "symlink"],
    "CWE-79": ["script-tag", "attribute-breakout", "javascript-uri", "svg-onload"],
    "CWE-918": ["cloud-metadata", "localhost-probe", "internal-range", "dns-rebinding"],
    "CWE-601": ["external-redirect", "javascript-scheme", "protocol-relative"],
    "CWE-1321": ["proto-key-injection", "constructor-prototype-walk"],
    "CWE-327": ["hash-collision", "rainbow-lookup"],
    "CWE-338": ["prng-prediction", "seed-bruteforce"],
    "CWE-347": ["jwt-none-alg", "alg-confusion", "key-confusion"],
    "CWE-798": ["credential-reuse", "secret-exfil"],
    "CWE-862": ["unauth-route-call", "direct-object-access"],
    "CWE-639": ["idor-param-swap", "tenant-crossover"],
    "CWE-489": ["debug-info-leak"],
    "CWE-295": ["mitm-intercept"],
    "CWE-749": ["browser-key-exfil"],
    "CWE-522": ["service-role-exfil"],
    "CWE-208": ["timing-oracle"],
}
