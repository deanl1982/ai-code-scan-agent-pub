"""Unit tests for src.agent.prompt_loader — system prompt loading and context injection."""

import os
import tempfile
from pathlib import Path

import pytest

from src.agent.prompt_loader import (
    detect_frameworks,
    detect_languages,
    load_system_prompt,
    prepare_system_prompt,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def prompts_dir(tmp_path):
    """Create a temporary prompts directory with a sample prompt file."""
    prompt_file = tmp_path / "security_audit_v1.1.txt"
    prompt_file.write_text("You are a security auditor.\nScan the code carefully.", encoding="utf-8")
    return tmp_path


# ---------------------------------------------------------------------------
# load_system_prompt
# ---------------------------------------------------------------------------

class TestLoadSystemPrompt:
    def test_load_existing_prompt(self, prompts_dir):
        text = load_system_prompt(version="v1.1", prompts_dir=prompts_dir)
        assert "security auditor" in text

    def test_version_without_v_prefix(self, prompts_dir):
        text = load_system_prompt(version="1.1", prompts_dir=prompts_dir)
        assert "security auditor" in text

    def test_missing_prompt_raises(self, prompts_dir):
        with pytest.raises(FileNotFoundError, match="security_audit_v99.0.txt"):
            load_system_prompt(version="v99.0", prompts_dir=prompts_dir)

    def test_loads_from_default_prompts_dir(self):
        """The actual prompt file at src/prompts/security_audit_v1.1.txt should exist."""
        text = load_system_prompt(version="v1.1")
        assert len(text) > 100  # The real prompt is substantial


# ---------------------------------------------------------------------------
# prepare_system_prompt
# ---------------------------------------------------------------------------

class TestPrepareSystemPrompt:
    def test_injects_repository_name(self, prompts_dir):
        text = prepare_system_prompt(
            repository_name="my-cool-repo",
            prompts_dir=prompts_dir,
        )
        assert "my-cool-repo" in text
        assert "security auditor" in text

    def test_injects_languages(self, prompts_dir):
        text = prepare_system_prompt(
            repository_name="repo",
            languages=["Python", "TypeScript"],
            prompts_dir=prompts_dir,
        )
        assert "Python" in text
        assert "TypeScript" in text

    def test_injects_frameworks(self, prompts_dir):
        text = prepare_system_prompt(
            repository_name="repo",
            frameworks=["Flask", "React"],
            prompts_dir=prompts_dir,
        )
        assert "Flask" in text
        assert "React" in text

    def test_injects_additional_context(self, prompts_dir):
        text = prepare_system_prompt(
            repository_name="repo",
            additional_context="PCI-DSS compliance required",
            prompts_dir=prompts_dir,
        )
        assert "PCI-DSS" in text

    def test_context_block_precedes_base_prompt(self, prompts_dir):
        text = prepare_system_prompt(
            repository_name="repo",
            prompts_dir=prompts_dir,
        )
        ctx_pos = text.index("Repository Context")
        base_pos = text.index("security auditor")
        assert ctx_pos < base_pos


# ---------------------------------------------------------------------------
# detect_languages
# ---------------------------------------------------------------------------

class TestDetectLanguages:
    def test_detects_python_and_js(self):
        files = [
            {"path": "src/app.py"},
            {"path": "src/index.js"},
            {"path": "src/utils.ts"},
        ]
        langs = detect_languages(files)
        assert "Python" in langs
        assert "JavaScript" in langs
        assert "TypeScript" in langs

    def test_deduplicates(self):
        files = [{"path": "a.py"}, {"path": "b.py"}, {"path": "c.py"}]
        langs = detect_languages(files)
        assert langs.count("Python") == 1

    def test_unknown_extension_ignored(self):
        files = [{"path": "data.xyz"}]
        assert detect_languages(files) == []

    def test_empty_files(self):
        assert detect_languages([]) == []

    def test_sorted_output(self):
        files = [{"path": "z.ts"}, {"path": "a.py"}, {"path": "m.go"}]
        langs = detect_languages(files)
        assert langs == sorted(langs)


# ---------------------------------------------------------------------------
# detect_frameworks
# ---------------------------------------------------------------------------

class TestDetectFrameworks:
    def test_detects_by_indicator_files(self):
        files = [
            {"path": "package.json", "content": "{}"},
            {"path": "requirements.txt", "content": "flask"},
        ]
        frameworks = detect_frameworks(files)
        assert "Node.js" in frameworks
        assert "Python (pip)" in frameworks

    def test_detects_flask_from_imports(self):
        files = [
            {"path": "app.py", "content": "from flask import Flask\napp = Flask(__name__)"},
        ]
        frameworks = detect_frameworks(files)
        assert "Flask" in frameworks

    def test_detects_django_from_imports(self):
        files = [
            {"path": "manage.py", "content": "import django\ndjango.setup()"},
        ]
        frameworks = detect_frameworks(files)
        assert "Django" in frameworks

    def test_detects_react_from_imports(self):
        files = [
            {"path": "App.tsx", "content": "import React from 'react';\nexport default App;"},
        ]
        frameworks = detect_frameworks(files)
        assert "React" in frameworks

    def test_empty_files(self):
        assert detect_frameworks([]) == []

    def test_sorted_output(self):
        files = [
            {"path": "package.json", "content": "{}"},
            {"path": "Dockerfile", "content": "FROM python:3.12"},
            {"path": "go.mod", "content": "module example"},
        ]
        frameworks = detect_frameworks(files)
        assert frameworks == sorted(frameworks)
