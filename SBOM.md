# Software bill of materials

[`sbom.cdx.json`](sbom.cdx.json) is a CycloneDX 1.6 source and declared runtime
dependency inventory. It records the source file hash, the documented Python 2.7
runtime, and the unpinned direct `pywin32` dependency. It does not identify an
installed Python patch version, a resolved pywin32 version, transitive dependencies,
Windows, Chrome, runner tools, or GitHub Actions.

Run `python3 scripts/generate_sbom.py` to regenerate the BOM and
`python3 scripts/generate_sbom.py --check` to verify it. The **SBOM freshness**
CI job checks pull requests to `master`. Source or README changes fail closed until imports and documented runtime
requirements are reviewed and their hashes and inventory are updated. Newly tracked files outside the documented scope also fail; update
the inventory to cover them. Stage new files before checking locally because the
check reads the Git index.
