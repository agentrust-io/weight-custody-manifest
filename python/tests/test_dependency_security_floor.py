"""Keep the runtime cryptography requirement above known vulnerable releases."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet


def _assert_supported_cryptography_range(dependencies: list[str]) -> None:
    requirements = [Requirement(value) for value in dependencies]
    cryptography = [value for value in requirements if value.name.lower() == "cryptography"]
    assert len(cryptography) == 1, "require one unconditional cryptography requirement"
    requirement = cryptography[0]
    assert requirement.marker is None, "the security floor must apply on every platform"
    assert requirement.url is None, "require a versioned cryptography dependency"
    # Compare normalized PEP 440 bounds, not spelling/order in pyproject.toml.
    # Examples alone cannot exhaustively exclude every possible 49.x release.
    assert requirement.specifier == SpecifierSet(">=50,<52"), "preserve the reviewed bounds"

    for version in ("50.0", "50.0.1", "50.0.2", "51.0", "51.0.1"):
        assert version in requirement.specifier, f"supported release {version} was excluded"
    for version in ("0", "48.0", "49.0", "49.0.1", "49.999", "52.0", "100.0"):
        assert version not in requirement.specifier, f"unsupported release {version} was admitted"


def test_cryptography_floor_excludes_vulnerable_49_x_releases() -> None:
    project = tomllib.loads(
        (Path(__file__).parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    )["project"]
    _assert_supported_cryptography_range(project["dependencies"])


@pytest.mark.parametrize(
    "requirement",
    ["cryptography>=50,<52", "cryptography < 52, >= 50.0.0", "Cryptography>=50,<52.0.0"],
)
def test_equivalent_supported_ranges_are_accepted(requirement: str) -> None:
    _assert_supported_cryptography_range(["pydantic>=2.7,<3", requirement])


@pytest.mark.parametrize(
    "requirement",
    [
        "cryptography<52",  # Removing the floor must fail.
        "cryptography>=49,<52",  # Lowering the floor must fail.
        "cryptography>=49.0.1,<52",
        "cryptography>=49.9999,<52",
        "cryptography>=50",  # Keep the reviewed upper bound as well.
        "cryptography>=50,<53",
        "cryptography>=50,<51",  # The newly admitted line must actually be admitted.
        'cryptography>=50,<52; sys_platform == "linux"',
    ],
)
def test_weakened_or_incomplete_ranges_are_rejected(requirement: str) -> None:
    with pytest.raises(AssertionError):
        _assert_supported_cryptography_range([requirement])


@pytest.mark.parametrize("dependencies", [[], ["cryptography>=50,<52"] * 2])
def test_missing_or_duplicate_requirements_are_rejected(dependencies: list[str]) -> None:
    with pytest.raises(AssertionError):
        _assert_supported_cryptography_range(dependencies)
