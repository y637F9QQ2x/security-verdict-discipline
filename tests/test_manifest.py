"""plugin.json and the repository files must satisfy the Binary Ninja extension rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from security_verdict_discipline import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binaryninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]
INSTALL = "Install via the Extension Manager (Plugins > Manage Extensions)."


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), f"{key} has type {type(value).__name__}"
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version_api_and_type(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]
    assert manifest["type"] == ["helper"] and set(manifest["type"]) <= ALLOWED_TYPES


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.0" == __version__


def test_name(manifest):
    name = manifest["name"]
    assert name == "Security Verdict Discipline"
    assert 0 < len(name) <= 64 and name.strip() == name
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in name.lower(), f"the name must not contain {word!r}"


def test_descriptions(manifest):
    description = manifest["description"]
    assert 0 < len(description) <= 80 and "\n" not in description
    long = manifest["longdescription"]
    for phrase in (
        "Audit Security Verdict Discipline",
        "return-discarded",
        "return-stored-but-never-branched",
        "sink-reached-on-deny-path",
        "SeAccessCheck",
        "at least N",
    ):
        assert phrase in long, phrase
    assert len(long) >= 100 and "\n## Features\n" in long and "\n## Usage\n" in long
    for target in re.findall(r"\]\(([^)]+)\)", long):
        assert target.startswith("https://"), target
    from security_verdict_discipline import plugin

    assert len(plugin.COMMANDS) == 1


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(text == INSTALL for text in instructions.values())


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_license_matches_the_license_file(manifest):
    assert set(manifest["license"]) == {"name", "text"}
    assert manifest["license"]["name"] == "MIT"
    on_disk = _read("LICENSE")
    assert "\r" not in on_disk, "LICENSE must use LF line endings"
    assert manifest["license"]["text"] == on_disk
    assert on_disk.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert on_disk.rstrip().endswith("OTHER DEALINGS IN THE\nSOFTWARE.")


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n") and "\r" not in raw
    assert raw == json.dumps(json.loads(raw), indent=2, ensure_ascii=False) + "\n"


def test_repository_layout():
    for name in (
        "plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", ".gitattributes", "pyproject.toml",
        ".github/workflows/ci.yml", ".github/workflows/release.yml",
    ):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py"):
        assert os.path.isfile(os.path.join(ROOT, "security_verdict_discipline", name)), name


def test_line_endings_and_gitignore():
    assert _read(".gitattributes").split() == ["*", "text=auto", "eol=lf"]
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries


def test_tool_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text
    assert 'include = ["security_verdict_discipline/core/*"]' in text and "fail_under = 90" in text and "branch = true" in text


def test_workflows():
    ci = _read(".github/workflows/ci.yml")
    assert "python -m coverage run -m pytest tests/" in ci and "python -m coverage report" in ci
    for version in ("3.10", "3.11", "3.12", "3.13"):
        assert f'"{version}"' in ci
    assert "os: [ubuntu-latest, windows-latest]" in ci
    assert 'python-version: ["3.10", "3.11", "3.12", "3.13"]' in ci
    assert "macos" not in ci.lower() and "include:" not in ci
    release = _read(".github/workflows/release.yml")
    assert "uses: Vector35/plugin_actions@v1" in release and "workflow_dispatch:" in release


def test_readme_documents_commands_settings_and_prior_art():
    readme = _read("README.md")
    from security_verdict_discipline import plugin

    for _, name, *_ in plugin.COMMANDS:
        assert name.split("\\", 1)[1] in readme, name
    for key, properties in plugin.SETTINGS:
        assert f"`{key}`" in readme and properties["title"] in readme, key
    for category in ("return-discarded", "return-stored-but-never-branched", "sink-reached-on-deny-path"):
        assert category in readme, category
    assert "\n## Prior art\n" in readme
    prior_art = readme.split("\n## Prior art\n", 1)[1].split("\n## ", 1)[0]
    for needle in ("NtObjectManager", "James Forshaw", "Trail of Bits", "VulnFanatic", "CWE-252", "CWE-253", "CodeQL", "clang-tidy"):
        assert needle in prior_art, needle
    assert "No code from" in readme and "not affiliated with or endorsed by" in prior_art
    license_section = readme.split("\n## License\n", 1)[1]
    assert "Vector35/sample_plugin" in license_section and "Vector35/binaryninja-api" in license_section
    assert readme.endswith("\nMIT, see [LICENSE](LICENSE).\n")
    assert "`SECURITY_VERDICT_DISCIPLINE_PERF`" in readme and "`BN_INSTALL_DIR`" in readme
    for target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme):
        assert target.startswith("https://"), target


NOTICES = {
    ".github/PROVENANCE.md": "Copyright (c) <year> <copyright holders>",
    "tests/fake_binaryninja/PROVENANCE.md": "Copyright (c) 2015-2026 Vector 35 Inc",
}


def test_third_party_material_is_credited_with_its_notice():
    readme = _read("README.md")
    license_section = readme.split("\n## License\n", 1)[1]
    for name, copyright_line in NOTICES.items():
        text = _read(name)
        assert copyright_line in text and "Permission is hereby granted, free of charge" in text, name
        assert "not affiliated with or endorsed by Vector 35" in text, name
        assert f"`{name}`" in license_section, name


def test_no_author_byline_in_the_readme():
    readme = _read("README.md")
    assert "Kazuma " + "Matsumoto" not in readme
    lowered = readme.lower()
    for phrase in ("co-authored" + "-by", "generated " + "with", "anthro" + "pic", "clau" + "de"):
        assert phrase not in lowered, phrase
    assert "\u2014" not in readme and "\u2013" not in readme


def test_no_personal_paths_in_shipped_files():
    pattern = re.compile(r"[A-Za-z]:[\\/]+(?:Us" + r"ers|To" + r"ols)[\\/]|/ho" + r"me/\w|App" + r"Data[\\/]")
    for directory, subdirectories, files in os.walk(ROOT):
        subdirectories[:] = [name for name in subdirectories if name not in ("__pycache__", ".pytest_cache", ".git")]
        for name in files:
            if name.endswith((".py", ".md", ".json", ".toml", ".yml")) or name in ("LICENSE", ".gitignore", ".gitattributes"):
                with open(os.path.join(directory, name), encoding="utf-8") as handle:
                    assert pattern.search(handle.read()) is None, os.path.relpath(os.path.join(directory, name), ROOT)
