import subprocess
import json
from pathlib import Path

def run_gitleaks(target_path: str) -> list[dict]:
    path = Path(target_path).resolve()

    if not path.exists():
        raise FileNotFoundError(f"Target path does not exist: {path}")
    
    result = subprocess.run(
        [
            "gitleaks",
            "detect",
            "--source", str(path),
            "--report-format", "json",
            "--report-path", "/tmp/gitleaks-report.json",
            "--no-git",
        ],
        capture_output=True,
        text=True
    )

    report = Path("/tmp/gitleaks-report.json")
    if not report.exists():
        return []
    
    with open(report) as f:
        try:
            findings = json.load(f)
            return findings if findings else []
        except json.JSONDecodeError:
            return []

def run_semgrep(target_path: str) -> list[dict]:
    path = Path(target_path).resolve()

    result = subprocess.run(
        [
            "semgrep",
            "scan",
            "--config", "p/secrets",
            "--config", "p/owasp-top-ten",
            "--config", "p/flask",
            "--json",
            "--exclude", "venv",
            "--exclude", "*.lock",
            "--exclude", "node_modules",
            str(path),
        ],
        capture_output=True,
        text=True
    )

    try:
        data = json.loads(result.stdout)
        results = data.get("results", [])
        return [r for r in results if "requires login" not in str(r.get("extra", {}).get("message", ""))]
    except json.JSONDecodeError:
        return []
    

GHOST_EXPLANATIONS = {
    "stripe-access-token": "Live Stripe key visible to anyone with repo access. Attackers drain your balance within minutes of a GitHub push.",
    "jwt": "JWT secret exposed. Anyone with this can forge auth tokens and impersonate any user in your app.",
    "openai-api-key": "OpenAI key exposed. Attackers run up thousands in API costs overnight.",
    "anthropic-api-key": "Anthropic key exposed. Immediate cost exposure and potential data access.",
    "generic-api-key": "API key exposed in plaintext. Rotate this immediately.",
    "detected-stripe-api-key": "Live Stripe key detected. Bots scan GitHub for this pattern every few minutes.",
}

def get_ghost_explanation(rule_id: str) -> str:
    rule_lower = rule_id.lower()
    for key, explanation in GHOST_EXPLANATIONS.items():
        if key in rule_lower:
            return explanation
    return "Sensitive value exposed in plaintext. Should be moved to environment variables."