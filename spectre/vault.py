import os
import shutil
import json
from pathlib import Path
from datetime import datetime


def create_snapshot(target_path: str) -> Path:
    """Snapshot all files that will be modified, for undo."""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    snapshot_dir = Path(target_path) / ".spectre" / "snapshots" / timestamp
    snapshot_dir.mkdir(parents=True, exist_ok=True)
    return snapshot_dir


def snapshot_file(file_path: str, snapshot_dir: Path):
    """Copy a single file into the snapshot directory."""
    src = Path(file_path)
    dest = snapshot_dir / src.name
    shutil.copy2(src, dest)


def write_vault(target_path: str, secrets: list[dict]):
    """Write found secrets to .spectre/vault as JSON."""
    vault_dir = Path(target_path) / ".spectre"
    vault_dir.mkdir(parents=True, exist_ok=True)
    vault_file = vault_dir / "vault.json"

    vault_data = {}
    for s in secrets:
        env_name = s["env_name"]
        vault_data[env_name] = s["secret"]

    with open(vault_file, "w") as f:
        json.dump(vault_data, f, indent=2)


def write_env_files(target_path: str, secrets: list[dict]):
    """Write .env with real values and .env.example with placeholders."""
    target = Path(target_path)

    # .env with real values
    env_lines = [f'{s["env_name"]}={s["secret"]}' for s in secrets]
    with open(target / ".env", "w") as f:
        f.write("\n".join(env_lines) + "\n")

    # .env.example with placeholders
    example_lines = [f'{s["env_name"]}=your_{s["env_name"].lower()}_here' for s in secrets]
    with open(target / ".env.example", "w") as f:
        f.write("\n".join(example_lines) + "\n")


def update_gitignore(target_path: str):
    """Make sure .env and .spectre/vault are in .gitignore."""
    gitignore = Path(target_path) / ".gitignore"
    
    protected = [".env", ".spectre/", "*.spectre"]
    
    existing = gitignore.read_text() if gitignore.exists() else ""
    
    additions = []
    for entry in protected:
        if entry not in existing:
            additions.append(entry)
    
    if additions:
        with open(gitignore, "a") as f:
            f.write("\n# Spectre\n")
            f.write("\n".join(additions) + "\n")

def write_gitleaksignore(target_path: str):
    """Tell gitleaks to ignore vault and env files."""
    ignore_file = Path(target_path) / ".gitleaksignore"
    content = ".spectre/\n.env\n"
    ignore_file.write_text(content)

def rewrite_file(file_path: str, secrets: list[dict]) -> int:
    """Replace hardcoded secrets with os.environ.get() calls. Returns number of replacements."""
    path = Path(file_path)
    content = path.read_text()
    replacements = 0

    for s in secrets:
        if s["secret"] in content:
            content = content.replace(
                f'"{s["secret"]}"',
                f'os.environ.get("{s["env_name"]}")'
            )
            content = content.replace(
                f"'{s['secret']}'",
                f'os.environ.get("{s["env_name"]}")'
            )
            replacements += 1

    # add import os if not present
    if replacements > 0 and "import os" not in content:
        content = "import os\n" + content

    path.write_text(content)
    return replacements


def get_latest_snapshot(target_path: str) -> Path | None:
    """Find the most recent snapshot for undo."""
    snapshots_dir = Path(target_path) / ".spectre" / "snapshots"
    if not snapshots_dir.exists():
        return None
    
    snapshots = sorted(snapshots_dir.iterdir(), reverse=True)
    return snapshots[0] if snapshots else None


def restore_snapshot(target_path: str) -> bool:
    """Restore files from the latest snapshot."""
    snapshot = get_latest_snapshot(target_path)
    if not snapshot:
        return False
    
    target = Path(target_path)
    for file in snapshot.iterdir():
        shutil.copy2(file, target / file.name)
    
    return True