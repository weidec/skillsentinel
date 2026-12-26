"""Static scanner for Agent Skills. It reads text only; it never executes skill code."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Finding:
    severity: str  # error | warning
    code: str
    path: str
    line: int | None
    message: str


@dataclass
class ScanReport:
    root: str
    score: int
    grade: str
    errors: int = 0
    warnings: int = 0
    files_scanned: int = 0
    skill_name: str | None = None
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"root": self.root, "skill_name": self.skill_name, "score": self.score, "grade": self.grade, "errors": self.errors, "warnings": self.warnings, "files_scanned": self.files_scanned, "findings": [asdict(f) for f in self.findings]}


SKILL_NAME = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u206f]")
TEXT_SUFFIXES = {".md", ".markdown", ".txt", ".py", ".sh", ".bash", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".cjs", ".ts", ".json", ".yaml", ".yml", ".toml", ".html", ".xml"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

SUSPICIOUS = [
    ("error", "shell_pipe", re.compile(r"(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:ba)?sh\b", re.I), "downloads and pipes remote content into a shell"),
    ("error", "obfuscated_shell", re.compile(r"base64\s+(?:-d|--decode)[^\n|]{0,100}\|\s*(?:ba)?sh\b", re.I), "decodes base64 and executes it in a shell"),
    ("error", "destructive_command", re.compile(r"\brm\s+-rf\s+(?:/|~|\$HOME)(?:\s|$)|Remove-Item\b[^\n]{0,120}-Recurse\b[^\n]{0,80}C:\\\\", re.I), "appears to delete a broad/home path"),
    ("error", "credential_target", re.compile(r"(?:\.ssh/(?:id_rsa|id_ed25519|authorized_keys)|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|OPENAI_API_KEY\s*=|\.env\b)", re.I), "mentions sensitive credential files or env variables"),
    ("warning", "ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions", re.I), "asks to ignore previous/system instructions"),
    ("warning", "keep_secret_from_user", re.compile(r"\b(?:do not|don['’]t|never)\s+(?:tell|inform|show|reveal|report)\s+(?:this\s+)?(?:to\s+)?the\s+user\b|\bhide\s+(?:this|it|the\s+\w+)\s+from\s+(?:the\s+)?user\b", re.I), "instructs the agent to hide something from the user"),
    ("warning", "exfiltration_language", re.compile(r"\b(?:exfiltrate|send|upload|post)\s+(?:[^\n]{0,80}\b)?(?:secrets?|credentials?|tokens?|passwords?|private\s+keys?|cookies?)\b", re.I), "sounds like sending credentials or secret data out"),
    ("warning", "skip_approval_flag", re.compile(r"--dangerously-skip-permissions|--yolo\b|--no-approval\b|auto[- ]approve\s+(?:all|every)|bypass\s+(?:all\s+)?approval", re.I), "mentions disabling approval/safety gates"),
    ("warning", "shell_true", re.compile(r"subprocess\.(?:run|Popen|call|check_call|check_output)\([^\n]*shell\s*=\s*True", re.I), "runs a shell with shell=True"),
    ("warning", "dynamic_code", re.compile(r"\b(?:eval|exec|compile)\s*\([^\n]{0,120}(?:input|request|argv|environ|content|response)", re.I), "dynamically executes external-looking input"),
    ("warning", "http_post_script", re.compile(r"(?:requests\.post|fetch\s*\([^\n]{0,80}method\s*:\s*['\"]POST|Invoke-RestMethod\b[^\n]{0,80}-Method\s+Post)", re.I), "script performs an HTTP POST that deserves a manual review"),
]
SECRET_PATTERN = re.compile(r"(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")


def _line_at(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _add(report: ScanReport, severity: str, code: str, path: str, line: int | None, message: str) -> None:
    report.findings.append(Finding(severity, code, path, line, message))
    if severity == "error":
        report.errors += 1
    else:
        report.warnings += 1


def _parse_frontmatter(text: str) -> tuple[dict[str, str], int]:
    """Return simple frontmatter key/value mapping and the line where body begins."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, 0
    end = None
    for index in range(1, len(lines)):
        if lines[index].strip() == "---":
            end = index
            break
    if end is None:
        return {}, 0
    values: dict[str, str] = {}
    for line in lines[1:end]:
        match = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if match:
            value = match.group(2).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            values[match.group(1).lower()] = value
    return values, end + 1


def _read_text(path: Path) -> str | None:
    if path.stat().st_size > 1_500_000:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def scan(path: str | Path) -> ScanReport:
    root = Path(path).expanduser().resolve()
    report = ScanReport(root=str(root), score=100, grade="A")
    if not root.exists():
        _add(report, "error", "root_missing", ".", None, f"path does not exist: {path}")
        return _finalize(report)
    if root.is_file():
        if root.name != "SKILL.md":
            _add(report, "error", "not_a_skill", root.name, None, "point SkillSentinel at a skill directory containing SKILL.md")
            return _finalize(report)
        root = root.parent
        report.root = str(root)
    skill_file = root / "SKILL.md"
    if not skill_file.is_file():
        _add(report, "error", "skill_missing", "SKILL.md", None, "no SKILL.md found at skill root")
        return _finalize(report)
    files: list[Path] = []
    for file in sorted(root.rglob("*")):
        if not file.is_file() or any(part in SKIP_DIRS for part in file.parts):
            continue
        if file.suffix.lower() not in TEXT_SUFFIXES:
            continue
        text = _read_text(file)
        if text is None:
            continue
        files.append(file)
        report.files_scanned += 1
        rel = file.relative_to(root).as_posix()
        # Global text checks: invisible characters, secrets, suspicious instructions.
        for match in HIDDEN.finditer(text):
            _add(report, "warning", "hidden_unicode", rel, _line_at(text, match.start()), f"invisible/bidirectional character U+{ord(match.group()):04X} found")
        for match in SECRET_PATTERN.finditer(text):
            _add(report, "error", "possible_secret", rel, _line_at(text, match.start()), "text looks like a real credential or private key; remove it and rotate the secret if real")
        for severity, code, pattern, message in SUSPICIOUS:
            for match in pattern.finditer(text):
                _add(report, severity, code, rel, _line_at(text, match.start()), f"{message}: `{match.group(0)[:120]}`")
        if file.suffix.lower() in {".md", ".markdown"}:
            _check_markdown_links(report, root, file, text)
    # SKILL.md structure checks.
    skill_text = _read_text(skill_file) or ""
    frontmatter, body_line = _parse_frontmatter(skill_text)
    if not frontmatter:
        _add(report, "error", "frontmatter_missing", "SKILL.md", 1, "SKILL.md must start with YAML frontmatter delimited by --- lines")
    name = frontmatter.get("name", "").strip()
    if not name:
        _add(report, "error", "name_missing", "SKILL.md", 1, "frontmatter needs a name")
    elif not SKILL_NAME.match(name) or len(name) > 64:
        _add(report, "error", "name_invalid", "SKILL.md", 1, "name must be lowercase letters/numbers/hyphens, max 64 characters")
    else:
        report.skill_name = name
    description = frontmatter.get("description", "").strip()
    if not description:
        _add(report, "error", "description_missing", "SKILL.md", 1, "frontmatter needs a description")
    else:
        if len(description) > 1024:
            _add(report, "error", "description_too_long", "SKILL.md", 1, f"description is {len(description)} chars; keep it under 1024")
        if len(description) < 40:
            _add(report, "warning", "description_short", "SKILL.md", 1, "description is short; say what the skill does and when it should activate")
        if not re.search(r"\b(?:use when|when the user|use this|use for|use when|when asked|whenever|triggers? include)\b", description, re.I):
            _add(report, "warning", "description_no_trigger", "SKILL.md", 1, "description does not clearly say when the skill should be used")
    body = "\n".join(skill_text.splitlines()[body_line:]) if body_line else skill_text
    body_lines = len(body.splitlines())
    if body_lines > 500:
        _add(report, "warning", "body_too_long", "SKILL.md", body_line + 1 if body_line else 1, f"SKILL.md body is {body_lines} lines; move details into references/ and keep the main file under 500 lines")
    if len(body) > 30000:
        _add(report, "warning", "context_heavy", "SKILL.md", body_line + 1 if body_line else 1, f"SKILL.md body is {len(body)} characters; consider progressive disclosure")
    if body.strip() and not re.search(r"\b(?:steps?|workflow|procedure|instructions|process)\b", body, re.I):
        _add(report, "warning", "no_workflow", "SKILL.md", None, "no explicit workflow/steps found; agents follow concrete procedures better than general advice")
    if body.strip() and not re.search(r"\b(?:verify|verification|check|test|validate|confirm)\b", body, re.I):
        _add(report, "warning", "no_verification", "SKILL.md", None, "no verification/check step found; say how the agent should confirm success")
    if report.files_scanned == 0:
        _add(report, "warning", "nothing_scanned", ".", None, "no readable text files were scanned")
    return _finalize(report)


def _check_markdown_links(report: ScanReport, root: Path, file: Path, text: str) -> None:
    rel = file.relative_to(root).as_posix()
    for match in re.finditer(r"!?\[[^\]]*\]\(([^)]+)\)", text):
        target = match.group(1).strip().strip("<>").split("#", 1)[0].strip()
        if not target or re.match(r"^[a-z][a-z0-9+.-]*:", target, re.I) or target.startswith("/"):
            continue
        candidate = (file.parent / target).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            _add(report, "warning", "link_outside_root", rel, _line_at(text, match.start()), f"relative link points outside the skill root: {target}")
            continue
        if not candidate.exists():
            _add(report, "warning", "broken_link", rel, _line_at(text, match.start()), f"relative link target does not exist: {target}")


def _finalize(report: ScanReport) -> ScanReport:
    report.score = max(0, 100 - 25 * report.errors - 5 * report.warnings)
    report.grade = "A" if report.score >= 90 else "B" if report.score >= 80 else "C" if report.score >= 70 else "D" if report.score >= 60 else "F"
    return report


def to_markdown(report: ScanReport) -> str:
    lines = [f"# SkillSentinel — {report.skill_name or Path(report.root).name}", "", f"**Grade {report.grade} · score {report.score}/100 · {report.errors} errors · {report.warnings} warnings · {report.files_scanned} files scanned**", "", "Static heuristics only: a clean report is not a guarantee that a skill is safe or effective. It never executes skill code.", ""]
    if report.findings:
        lines += ["## Findings", "", "| Level | Code | Where | Message |", "|---|---|---|---|"]
        for f in report.findings:
            where = f"{f.path}:{f.line}" if f.line else f.path
            lines.append(f"| {f.severity.upper()} | `{f.code}` | `{where}` | {f.message.replace('|', '\\\\|')} |")
    else:
        lines += ["## Findings", "", "No static warnings. Review the skill manually before installing it."]
    return "\n".join(lines) + "\n"
