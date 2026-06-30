import typer
from rich.console import Console
from rich.table import Table
from rich import box
from pathlib import Path
from spectre.scanner import run_gitleaks, run_semgrep, get_ghost_explanation
from spectre.vault import (
    create_snapshot,
    snapshot_file,
    write_vault,
    write_env_files,
    update_gitignore,
    rewrite_file,
    restore_snapshot,
    write_gitleaksignore
)
from spectre.ai import explain_finding

app = typer.Typer()
console = Console()


@app.command(name="ready")
def scan_ready(path: str = typer.Option(".", "--path", "-p", help="Path to your project")):
    findings_gitleaks = run_gitleaks(path)
    findings_semgrep = run_semgrep(path)

    total = len(findings_gitleaks) + len(findings_semgrep)

    if total == 0:
        console.print("[bold green]✓ No secrets found.[/bold green]\n")
        return

    console.print(f"[bold red]✗ {total} issue(s) found[/bold red]\n")

    table = Table(box=box.ROUNDED, show_header=True, header_style="bold red")
    table.add_column("Source", style="dim", width=10)
    table.add_column("Type", style="yellow", width=25)
    table.add_column("File", style="cyan", width=40)
    table.add_column("Line", style="white", width=6)
    table.add_column("Match", style="red", width=30)

    for f in findings_gitleaks:
        table.add_row(
            "gitleaks",
            f.get("RuleID", "unknown"),
            f.get("File", "unknown"),
            str(f.get("StartLine", "?")),
            f.get("Secret", "")[:30] + "...",
        )

    for f in findings_semgrep:
        path_str = f.get("path", "unknown")
        line = str(f.get("start", {}).get("line", "?"))
        rule = f.get("check_id", "unknown").split(".")[-1]
        match = f.get("extra", {}).get("lines", "")[:30] + "..."
        table.add_row(
            "semgrep",
            rule,
            path_str,
            line,
            match,
        )

    console.print(table)

    console.print("\n[bold white]◈ GHOST DIFF[/bold white]\n")
    
    seen = set()
    all_findings = [(f.get("RuleID", "unknown"), f.get("File", "unknown"), f.get("StartLine", "?"), f.get("Secret", ""), "gitleaks") for f in findings_gitleaks]
    all_findings += [(f.get("check_id", "unknown").split(".")[-1], f.get("path", "unknown"), f.get("start", {}).get("line", "?"), f.get("extra", {}).get("lines", ""), "semgrep") for f in findings_semgrep]

    for rule, file, line, secret, source in all_findings:
        key = (rule, file, line)
        if key in seen:
            continue
        seen.add(key)

        explanation = get_ghost_explanation(rule)
        short_file = Path(file).name

        console.print(f"  [dim]{short_file}:{line}[/dim]")
        console.print(f"  [red]- {secret[:50]}[/red]")
        console.print(f"  [green]+ process.env.{rule.upper().replace('-', '_')}[/green]")
        console.print(f"  [dim yellow]WHY: {explanation}[/dim yellow]\n")

    console.print(f"\n[bold yellow]⚠ You were {total * 3} minutes from a breach.[/bold yellow]\n")

    console.print("[dim]Want a detailed explanation of a finding?[/dim]")
    choice = typer.prompt("Enter a number (1-{}) or press Enter to skip".format(len(all_findings)), default="")
    
    if choice.strip().isdigit():
        idx = int(choice.strip()) - 1
        if 0 <= idx < len(all_findings):
            rule, file, line, secret, source = all_findings[idx]
            console.print(f"\n[bold cyan]◈ Analyzing finding #{idx+1}...[/bold cyan]\n")
            explanation = explain_finding(rule, file, secret)
            console.print(f"[white]{explanation}[/white]")

    """ Remediation """
    if total == 0:
        return

    console.print("\n[bold white]Apply auto-remediation?[/bold white]")
    console.print("[dim]This will:[/dim]")
    console.print("[dim]  → Snapshot all modified files for undo[/dim]")
    console.print("[dim]  → Move secrets to .spectre/vault[/dim]")
    console.print("[dim]  → Rewrite files to use env vars[/dim]")
    console.print("[dim]  → Generate .env and .env.example[/dim]")
    console.print("[dim]  → Update .gitignore[/dim]\n")

    confirm = typer.confirm("Proceed?")
    if not confirm:
        console.print("\n[dim]Skipped. Run spectre undo to restore anytime.[/dim]\n")
        return

    # build secrets list from gitleaks findings
    SOURCE_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".env.local"}
    secrets = []
    affected_files = {
        s["file"] for s in secrets 
        if Path(s["file"]).suffix in SOURCE_EXTENSIONS
        and ".spectre" not in s["file"]
        and s["file"] != str(Path(path) / ".env")
    }
    
    for f in findings_gitleaks:
        rule = f.get("RuleID", "unknown")
        secret = f.get("Secret", "")
        file = f.get("File", "")
        env_name = rule.upper().replace("-", "_")

        if secret and file:
            secrets.append({
                "env_name": env_name,
                "secret": secret,
                "file": file,
                "rule": rule,
            })
            affected_files.add(file)

    if not secrets:
        console.print("[dim]No auto-fixable secrets found.[/dim]\n")
        return

    snapshot_dir = create_snapshot(path)
    for file in affected_files:
        snapshot_file(file, snapshot_dir)
    console.print(f"\n[dim]✓ Snapshot saved to {snapshot_dir}[/dim]")

    for file in affected_files:
        file_secrets = [s for s in secrets if s["file"] == file]
        count = rewrite_file(file, file_secrets)
        console.print(f"[dim]✓ Rewrote {count} secret(s) in {Path(file).name}[/dim]")

    write_vault(path, secrets)
    write_env_files(path, secrets)
    update_gitignore(path)
    write_gitleaksignore(path)

    console.print("\n[bold green]✓ Remediation complete.[/bold green]")
    console.print("[dim]  .spectre/vault.json  → encrypted secret store[/dim]")
    console.print("[dim]  .env                 → your local env vars[/dim]")
    console.print("[dim]  .env.example         → safe to commit[/dim]")
    console.print("[dim]  Run spectre undo to restore previous state.[/dim]\n")
    
@app.command(name="undo")
def scan_undo(path: str = typer.Option(".", "--path", "-p", help="Path to your project")):
    """Restore files from the last snapshot."""
    console.print("\n[bold red]◈ SPECTRE[/bold red] [dim]restoring snapshot...[/dim]\n")

    success = restore_snapshot(path)

    if success:
        console.print("[bold green]✓ Restored to previous state.[/bold green]\n")
    else:
        console.print("[bold red]✗ No snapshot found.[/bold red]\n")

def main():
    app()