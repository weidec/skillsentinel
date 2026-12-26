# SkillSentinel

**A static quality and safety audit for Agent Skills. Install with your eyes open.**

Agent Skills can ask an agent to run commands, read files, and call APIs. Before installing one from a random GitHub repository, run a static audit. SkillSentinel reads a skill folder — never executes its code — and reports structural problems, broken references, hidden text, and risky instructions.

```bash
python -m skillsentinel path/to/skill
python -m skillsentinel path/to/skill --json
python -m skillsentinel path/to/skill --strict   # warnings also exit 1
python -m skillsentinel path/to/skill --out report.md
```

No install step and no dependencies. Requires Python 3.10+.

## What it checks

**Structure and quality**

- `SKILL.md` exists and starts with valid frontmatter;
- `name` is lowercase alphanumeric/hyphen and ≤ 64 characters;
- `description` is present, under 1024 chars, and includes a trigger such as “Use when the user…”;
- body not oversized (> 500 lines or > 30,000 chars triggers a warning);
- explicit workflow/steps and verification text;
- relative Markdown links exist.

**Safety heuristics across text/code files**

- download-piped-to-shell (`curl … | bash`), base64-piped-to-shell;
- destructive permission flags (`--dangerously-skip-permissions`, `--yolo`);
- sensitive credential targets (`.env`, private keys, cloud secret variable names);
- credential-looking strings (`sk-…`, `ghp_…`, AWS keys, private key blocks);
- instructions to ignore previous/system instructions or hide something from the user;
- exfiltration language, broad deletion commands, `subprocess(..., shell=True)`, dynamic `eval`/`exec`, HTTP POST calls;
- invisible/bidirectional Unicode characters that hide text from readers.

Each finding has severity, rule code, file path, line number and a short reason. The report shows a heuristic score/grade:

```
Grade B · score 80/100 · 0 errors · 4 warnings · 3 files scanned
```

Score = `100 − 25 × errors − 5 × warnings` (floored at 0). Errors fail the command; warnings fail only under `--strict`.

## Example

```bash
python -m skillsentinel ../launchframe
```

Run it on any plain folder — a skill does not need to be installed or executable for this audit.

## Test it

```bash
python -m unittest discover -s tests -v
```

9 tests cover clean skills, missing frontmatter, invalid names and trigger warnings, broken links, hidden Unicode, dangerous shell scripts, approval bypasses, secrets, missing roots and CLI exit behavior.

## What a clean report does **not** mean

SkillSentinel is a static linter with regex heuristics, not an antivirus, sandbox or proof of safety. A malicious or poorly written skill can avoid every pattern; a benign skill can match one (e.g., a security skill quoting an attack example). Read the flagged lines and the whole skill before trusting it. Never install a third-party skill with `--yolo`-style permissions on a primary machine.

MIT licensed. Part of the HarnessCraft toolkit.

