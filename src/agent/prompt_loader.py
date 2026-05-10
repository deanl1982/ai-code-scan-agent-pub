"""
prompt_loader.py — Loads and prepares the security audit system prompt.

Reads the v1.1 system prompt from the embedded text file and injects
dynamic context about the repository being scanned (name, detected
languages, framework information). Supports prompt versioning by
loading from the prompts/ directory.
"""

from __future__ import annotations

import os
from pathlib import Path


# Default path to the prompts directory, relative to this file's location
_PROMPTS_DIR = Path(__file__).resolve().parent.parent / "prompts"


def load_system_prompt(
    version: str = "v1.1",
    prompts_dir: str | Path | None = None,
) -> str:
    """
    Load the security audit system prompt from the prompts directory.

    Args:
        version: Prompt version string (e.g. "v1.1"). Maps to the filename
                 security_audit_{version}.txt in the prompts directory.
        prompts_dir: Optional override for the prompts directory path.
                     Defaults to src/prompts/ relative to this file.

    Returns:
        The raw system prompt text.

    Raises:
        FileNotFoundError: If the prompt file does not exist.
    """
    base_dir = Path(prompts_dir) if prompts_dir else _PROMPTS_DIR
    # Convert version format: "v1.1" -> "v1.1", "1.1" -> "v1.1"
    version_str = version if version.startswith("v") else f"v{version}"
    filename = f"security_audit_{version_str}.txt"
    prompt_path = base_dir / filename

    if not prompt_path.exists():
        raise FileNotFoundError(
            f"System prompt file not found: {prompt_path}. "
            f"Available prompts: {list(base_dir.glob('security_audit_*.txt'))}"
        )

    return prompt_path.read_text(encoding="utf-8")


def prepare_system_prompt(
    repository_name: str,
    languages: list[str] | None = None,
    frameworks: list[str] | None = None,
    additional_context: str = "",
    version: str = "v1.1",
    prompts_dir: str | Path | None = None,
) -> str:
    """
    Load the system prompt and inject dynamic repository context.

    Prepends a context block to the base system prompt so the LLM knows
    which repository it is auditing, what languages are present, and any
    additional context the caller wants to provide.

    Args:
        repository_name: Name of the repository being audited.
        languages: List of programming languages detected in the repo
                   (e.g. ["Python", "JavaScript", "TypeScript"]).
        frameworks: List of frameworks detected (e.g. ["Flask", "React"]).
        additional_context: Free-text additional context to include
                           (e.g. deployment target, compliance requirements).
        version: Prompt version to load.
        prompts_dir: Optional override for the prompts directory.

    Returns:
        The complete system prompt with dynamic context prepended.
    """
    # Load the base prompt
    base_prompt = load_system_prompt(version=version, prompts_dir=prompts_dir)

    # Build the dynamic context block
    context_lines = [
        "# Repository Context (auto-injected by the scanning agent)",
        "",
        f"- **Repository**: {repository_name}",
        f"- **Audit date**: {_current_date()}",
    ]

    if languages:
        context_lines.append(f"- **Languages detected**: {', '.join(languages)}")

    if frameworks:
        context_lines.append(f"- **Frameworks detected**: {', '.join(frameworks)}")

    if additional_context:
        context_lines.append(f"- **Additional context**: {additional_context}")

    context_lines.append("")
    context_lines.append("---")
    context_lines.append("")

    context_block = "\n".join(context_lines)

    return context_block + base_prompt


def detect_languages(files: list[dict]) -> list[str]:
    """
    Detect programming languages from a list of file paths.

    Args:
        files: List of dicts with a 'path' key containing the file path.

    Returns:
        Sorted list of unique language names detected.
    """
    # Map file extensions to language names
    extension_map = {
        ".py": "Python",
        ".js": "JavaScript",
        ".ts": "TypeScript",
        ".tsx": "TypeScript (React)",
        ".jsx": "JavaScript (React)",
        ".cs": "C#",
        ".java": "Java",
        ".go": "Go",
        ".rs": "Rust",
        ".rb": "Ruby",
        ".php": "PHP",
        ".swift": "Swift",
        ".kt": "Kotlin",
        ".scala": "Scala",
        ".cpp": "C++",
        ".c": "C",
        ".h": "C/C++ Header",
        ".sql": "SQL",
        ".sh": "Shell",
        ".ps1": "PowerShell",
        ".bicep": "Bicep",
        ".tf": "Terraform",
        ".yaml": "YAML",
        ".yml": "YAML",
        ".json": "JSON",
        ".xml": "XML",
        ".html": "HTML",
        ".css": "CSS",
        ".scss": "SCSS",
    }

    languages = set()
    for file_info in files:
        path = file_info.get("path", "")
        ext = os.path.splitext(path)[1].lower()
        if ext in extension_map:
            languages.add(extension_map[ext])

    return sorted(languages)


def detect_frameworks(files: list[dict]) -> list[str]:
    """
    Detect frameworks from file names and common framework indicator files.

    Args:
        files: List of dicts with 'path' and 'content' keys.

    Returns:
        Sorted list of unique framework names detected.
    """
    frameworks = set()
    file_paths = {f.get("path", "") for f in files}

    # Framework detection by indicator files
    indicators = {
        "package.json": "Node.js",
        "requirements.txt": "Python (pip)",
        "pyproject.toml": "Python",
        "Pipfile": "Python (Pipenv)",
        "Gemfile": "Ruby on Rails",
        "go.mod": "Go",
        "Cargo.toml": "Rust",
        "pom.xml": "Java (Maven)",
        "build.gradle": "Java (Gradle)",
        "angular.json": "Angular",
        "next.config.js": "Next.js",
        "next.config.ts": "Next.js",
        "nuxt.config.js": "Nuxt.js",
        "vue.config.js": "Vue.js",
        "svelte.config.js": "Svelte",
        "Dockerfile": "Docker",
        "docker-compose.yml": "Docker Compose",
        "docker-compose.yaml": "Docker Compose",
        "terraform.tf": "Terraform",
        "main.bicep": "Bicep (Azure IaC)",
        ".csproj": ".NET",
    }

    for indicator_file, framework in indicators.items():
        # Check if any file path ends with the indicator
        for path in file_paths:
            if path.endswith(indicator_file):
                frameworks.add(framework)
                break

    # Content-based detection for common frameworks
    for file_info in files:
        content = file_info.get("content", "")
        path = file_info.get("path", "")

        # Only check Python and JS files for framework imports
        if path.endswith(".py") and len(content) < 50000:
            if "from flask" in content or "import flask" in content:
                frameworks.add("Flask")
            if "from django" in content or "import django" in content:
                frameworks.add("Django")
            if "from fastapi" in content or "import fastapi" in content:
                frameworks.add("FastAPI")

        if path.endswith((".js", ".ts", ".tsx", ".jsx")) and len(content) < 50000:
            if "from 'react'" in content or "from \"react\"" in content:
                frameworks.add("React")
            if "from 'express'" in content or "from \"express\"" in content:
                frameworks.add("Express.js")
            if "from '@angular" in content:
                frameworks.add("Angular")

    return sorted(frameworks)


def _current_date() -> str:
    """Return the current date in ISO format."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")
