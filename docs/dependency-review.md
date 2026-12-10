# Dependency review: Pydantic and pydantic-core

Vajra Sentinel declares Pydantic as a runtime dependency. It does not declare `pydantic-core` directly, but Pydantic requires it.

**Verified path for the checked-in snapshot:** Vajra Sentinel → `pydantic==2.13.5` → `pydantic-core==2.46.5`

| What to check | Evidence |
| --- | --- |
| Vajra Sentinel declares Pydantic | [Project manifest](../pyproject.toml) lists `pydantic>=2.11,<3.0`. |
| Pydantic requires pydantic-core | [Pydantic 2.13.5's release manifest](https://github.com/pydantic/pydantic/blob/v2.13.5/pyproject.toml#L43-L50) pins `pydantic-core==2.46.5`. |
| Both versions appear in the snapshot | The [CycloneDX inventory](../artifacts/sbom.cdx.json) lists Pydantic 2.13.5 and `pydantic_core` 2.46.5. Python package names treat hyphens and underscores as equivalent. |

The inventory confirms which versions were recorded, but its dependency entries do not encode the parent-child relationship. The two manifests establish that relationship. This is one verified path, not a complete dependency graph or proof that a fresh install resolves to the same versions.

The [CI workflow](../.github/workflows/ci.yml) runs `pip-audit` to check resolved packages against known advisories. An audit can flag a package version, but this review traces why that package is present. It does not report a fresh audit result, determine runtime exposure, or claim that a package is free of vulnerabilities.
