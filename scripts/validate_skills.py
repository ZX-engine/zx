#!/usr/bin/env python3
"""Validate the canonical ZX skill collection against the live 1.2.3 contract.

Checks:
  * every skill directory has a SKILL.md with valid, matching frontmatter;
  * skill ids are unique, lowercase kebab-case, and match their directories;
  * referenced supporting files (relative markdown links) exist;
  * every `op` used in a JSON example is a real current MCP operation;
  * no placeholder text or fabricated CLI commands are present;
  * the readiness skill documents the three initialization cases and the gate;
  * the managed `zx-expert` skill retains the distribution contract.

Exit code 0 only when every check passes.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SKILLS = REPO / "skills"
SCHEMA = REPO / "crates/zx-ai/schema/zx-tool.schema.json"
WORKSPACE_VERSION = re.search(
    r'(?m)^version\s*=\s*"([^"]+)"', (REPO / "Cargo.toml").read_text(encoding="utf-8")
).group(1)

ID_PATTERN = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
REQUIRED_SECTIONS = (
    "purpose",
    "activation",
    "when not",
    "precondition",
    "workflow",
    "error handling",
    "verification",
    "safety",
)
KNOWN_CLI = {
    "info", "init", "status", "read", "doctor", "index", "search", "mcp-engine",
    "skills", "schema", "mcp", "mailbox", "bridge", "stdio", "ipc", "runtime",
}
PLACEHOLDERS = ("TBD:", "FIXME:", "lorem ipsum", "PLACEHOLDER", "TODO:")

failures: list[str] = []
checks = 0


def fail(skill: str, message: str) -> None:
    failures.append(f"{skill}: {message}")


def parse_frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---\n"):
        return {}
    end = text.find("\n---", 4)
    if end < 0:
        return {}
    block = text[4:end]
    values: dict[str, str] = {}
    for line in block.splitlines():
        if ":" in line and not line.startswith(" "):
            key, _, value = line.partition(":")
            values[key.strip()] = value.strip().strip('"')
    return values


def load_operations() -> set[str]:
    schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    ops: set[str] = set()
    for variant in schema["inputSchema"]["oneOf"]:
        op = variant["properties"]["op"]
        if "const" in op:
            ops.add(op["const"])
        ops.update(op.get("enum", []))
    return ops


def main() -> int:
    global checks
    if not SKILLS.is_dir():
        print("FAIL: skills directory missing")
        return 1
    operations = load_operations()
    expected_managed = "zx-expert"
    managed_ok = False
    seen: dict[str, Path] = {}

    skill_dirs = sorted(p for p in SKILLS.iterdir() if p.is_dir())
    if not skill_dirs:
        print("FAIL: no skill directories found")
        return 1

    for skill in skill_dirs:
        checks += 1
        skill_id = skill.name
        if not ID_PATTERN.match(skill_id):
            fail(skill_id, "directory name is not lowercase kebab-case")
        if skill_id in seen:
            fail(skill_id, "duplicate skill id")
        seen[skill_id] = skill
        markdown = skill / "SKILL.md"
        if not markdown.is_file():
            fail(skill_id, "missing SKILL.md")
            continue
        text = markdown.read_text(encoding="utf-8")
        front = parse_frontmatter(text)
        name = front.get("name", "")
        if name != skill_id:
            fail(skill_id, f"frontmatter name {name!r} does not match directory")
        description = front.get("description", "")
        if len(description) < 40:
            fail(skill_id, "description is missing or too short for discovery")
        if len(description) > 1200:
            fail(skill_id, "description is too long")
        if "zx/version" not in text:
            fail(skill_id, "missing zx/version metadata marker")
        if f'"{WORKSPACE_VERSION}"' not in text and f"zx/version: {WORKSPACE_VERSION}" not in text:
            fail(skill_id, f"zx/version does not match workspace version {WORKSPACE_VERSION}")
        lowered = text.lower()
        for section in REQUIRED_SECTIONS:
            if section not in lowered:
                fail(skill_id, f"missing required section marker {section!r}")
        for placeholder in PLACEHOLDERS:
            if placeholder.lower() in lowered:
                fail(skill_id, f"placeholder text found: {placeholder!r}")

        # Referenced supporting files must exist (relative to the skill dir).
        for target in re.findall(r"`((?:\\.\\./)?(?:references|workflows|examples)/[^`]+)`", text):
            if " " in target:
                continue
            candidate = (skill / target).resolve()
            if not candidate.is_file():
                fail(skill_id, f"referenced supporting file missing: {target}")

        # JSON example ops must be real operations.
        for example in re.findall(r"\{[^{}]*\"op\"\s*:\s*\"([a-z_]+)\"[^{}]*\}", text):
            checks += 1
            if example not in operations:
                fail(skill_id, f"example uses unknown ZX operation: {example!r}")

        # CLI commands mentioned must be real top-level commands.
        for command in re.findall(r"(?<![\\w.])zx\\s+([a-z][a-z0-9_-]*)", text):
            if command in {"exe", "help", "version"}:
                continue
            checks += 1
            if command not in KNOWN_CLI:
                fail(skill_id, f"unknown CLI command mentioned: zx {command}")

        if skill_id == expected_managed:
            managed_ok = "name: zx-expert" in text and "zx/version" in text
    if not managed_ok:
        fail(expected_managed, "managed distribution contract (name: zx-expert + zx/version) is broken")

    # Readiness skill must cover the three real initialization cases and the gate.
    readiness = seen.get("zx-project-readiness")
    if readiness is None:
        fail("zx-project-readiness", "readiness skill is missing")
    else:
        text = (readiness / "SKILL.md").read_text(encoding="utf-8").lower()
        for marker in ("case 1", "case 2", "case 3", "readiness gate"):
            checks += 1
            if marker not in text:
                fail("zx-project-readiness", f"missing initialization-case marker {marker!r}")
        checklist = readiness / "references" / "readiness-checklist.md"
        checks += 1
        if not checklist.is_file():
            fail("zx-project-readiness", "readiness checklist reference missing")

    print(f"workspace version: {WORKSPACE_VERSION}")
    print(f"skills discovered: {len(seen)} -> {', '.join(sorted(seen))}")
    print(f"checks executed: {checks}")
    if failures:
        print(f"FAIL ({len(failures)} issue(s)):")
        for item in failures:
            print(f"  - {item}")
        return 1
    print("PASS: skill collection is consistent with the 1.2.3 contract")
    return 0


if __name__ == "__main__":
    sys.exit(main())

