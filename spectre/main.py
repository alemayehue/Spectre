import typer
from rich.console import Console
from rich.table import Table
from rich import box
from pathlib import Path
from spectre.scanner import run_gitleaks, run_semgrep, get_ghost_explanation

app = typer.Typer()
console = Console()


@app.command()
def scan(path: str = typer.Option(".", "--path", "-p", help="Path to your project")):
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

def main():
    app()