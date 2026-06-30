import time
from rich.console import Console

console = Console()

STUB_EXPLANATIONS = {
    "stripe-access-token": """[STUBBED RESPONSE]

This is a live Stripe secret key. Anyone with access to this repository — 
or anyone who finds it via a public GitHub search — can use it to access 
your Stripe account programmatically.

What an attacker does with it:
  → Pull customer payment data and transaction history
  → Issue refunds or transfers from your account
  → Create fraudulent charges that appear to come from you

Fix — paste this into Cursor:
  "Move this Stripe key to an environment variable using os.environ.get(), 
  and rotate the key in the Stripe dashboard since it's been exposed."
""",
    "jwt": """[STUBBED RESPONSE]

This is a JWT signing secret or token. If this is your app's signing key, 
anyone who has it can forge valid auth tokens for any user.

What an attacker does with it:
  → Generate a token claiming to be any user, including admins
  → Bypass your authentication system entirely
  → Access any account without a password

Fix — paste this into Cursor:
  "Move this JWT secret to an environment variable. If this is a Supabase 
  service role key, regenerate it immediately in the Supabase dashboard."
""",
}


def explain_finding(rule_id: str, file: str, secret: str) -> str:
    """Stub version - returns canned explanation instead of calling Claude."""
    time.sleep(0.5)  # simulate API latency for realistic feel
    
    rule_lower = rule_id.lower()
    for key, explanation in STUB_EXPLANATIONS.items():
        if key in rule_lower:
            return explanation
    
    return f"""[STUBBED RESPONSE]

This secret was detected by rule: {rule_id}
File: {file}

A real explanation would appear here once Claude API is connected.
For now this confirms the interactive flow works end to end.
"""