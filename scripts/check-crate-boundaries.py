#!/usr/bin/env python3
"""Crate-boundary (layering) gate for the Twigpine workspace.

Reads `cargo metadata --format-version 1 --no-deps` (manifest parsing only,
nothing is compiled) and fails if any workspace crate depends on another
workspace crate that the matrix below does not allow.

The matrix is an allowlist of dependent -> dependency edges, so a new edge is
a failure whether or not anyone thought to deny it. A workspace crate that is
not described here is also a failure: adding a crate must be a conscious
decision about where it sits in the layering.

Dependency kinds (normal, dev, build) all count. A dev-dependency still builds
the dependency for tests and can hide a layering inversion, so it is allowed
only where the matrix says so. Edges in DEV_ONLY are accepted only as
dev-dependencies: promoting one to a normal or build dependency is a failure.

Runnable from anywhere in the repo.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

# dependent -> the workspace crates it may depend on.
#
# Derived from the current design:
#   twigpine-core        foundation: crypto/DID/CID/UCAN/HTTP-signature/ref-cert
#                        primitives. Nothing in the workspace sits below it, so
#                        it depends on no workspace crate.
#   icaptcha-client      thin HTTP client for the iCaptcha service; needs core
#                        for the shared primitives it speaks in.
#   twigpine-attest      provenance attachments for ref-update certs; core is a
#                        dev-dependency only (test fixtures), not a build edge.
#   git-remote-twigpine  git remote helper; rides core's shared key/URL code.
#   twigpine-cli         user-facing CLI; sits on core + the captcha client.
#   twigpine-node        daemon; sits on core. twigpine-cli is a dev-dependency
#                        only (the model-hosting e2e drives it in-process).
#
# Nothing may depend on twigpine-node: it is the top of the stack. A binary
# that genuinely needs the node library must be added here deliberately.
ALLOWED: dict[str, frozenset[str]] = {
    "twigpine-core": frozenset(),
    "icaptcha-client": frozenset({"twigpine-core"}),
    "twigpine-attest": frozenset({"twigpine-core"}),
    "git-remote-twigpine": frozenset({"twigpine-core"}),
    "twigpine-cli": frozenset({"twigpine-core", "icaptcha-client"}),
    "twigpine-node": frozenset({"twigpine-core", "twigpine-cli"}),
}

# Edges the design permits only as dev-dependencies (test fixtures, in-process
# e2e drivers). A normal or build dependency on the same crate is a layering
# inversion even though the pair appears in ALLOWED.
DEV_ONLY: frozenset[tuple[str, str]] = frozenset(
    {
        ("twigpine-node", "twigpine-cli"),
        ("twigpine-attest", "twigpine-core"),
    }
)


def workspace_metadata(root: Path) -> dict:
    """Parse the workspace manifests via cargo metadata (never compiles)."""
    try:
        out = subprocess.run(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--manifest-path",
                str(root / "Cargo.toml"),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError as err:
        sys.stderr.write(err.stderr or str(err))
        raise SystemExit("ERROR: cargo metadata failed; cannot check crate boundaries")
    return json.loads(out.stdout)


def load_metadata(root: Path, metadata_path: str | None) -> dict:
    """Read cargo metadata from the workspace, or from a fixture file (tests)."""
    if metadata_path is None:
        return workspace_metadata(root)
    return json.loads(Path(metadata_path).read_text())


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    metadata_path: str | None = None
    if args:
        if len(args) == 2 and args[0] == "--metadata":
            metadata_path = args[1]
        else:
            sys.stderr.write("usage: check-crate-boundaries.py [--metadata FILE]\n")
            return 2
    root = Path(__file__).resolve().parents[1]
    packages = load_metadata(root, metadata_path)["packages"]
    members = {package["name"] for package in packages}

    unknown = sorted(members - ALLOWED.keys())
    stale = sorted(ALLOWED.keys() - members)

    edges: set[tuple[str, str, str]] = set()
    for package in packages:
        for dep in package["dependencies"]:
            if dep["name"] in members:
                kind = dep.get("kind") or "normal"
                edges.add((package["name"], dep["name"], kind))

    def violation_reason(dependent: str, dependency: str, kind: str) -> str | None:
        if dependent not in ALLOWED or dependency not in ALLOWED[dependent]:
            return "not allowed"
        if (dependent, dependency) in DEV_ONLY and kind != "dev":
            return "dev-dependency only"
        return None

    violations = sorted(
        f"{dependent} -> {dependency} ({kind}): {reason}"
        for dependent, dependency, kind in edges
        if (reason := violation_reason(dependent, dependency, kind))
    )

    failed = False
    if unknown:
        failed = True
        print(
            "ERROR: workspace crate(s) missing from the layering matrix:",
            file=sys.stderr,
        )
        for name in unknown:
            print(f"  {name}", file=sys.stderr)
        print(
            "Add each to ALLOWED in this script with the edges it is meant to have.",
            file=sys.stderr,
        )
    if stale:
        print(
            "NOTE: matrix entries for crates no longer in the workspace "
            "(safe to prune): " + ", ".join(stale),
            file=sys.stderr,
        )
    if violations:
        failed = True
        print(
            "ERROR: workspace crate dependency violates the layering matrix:",
            file=sys.stderr,
        )
        for violation in violations:
            print(violation, file=sys.stderr)

    if failed:
        return 1
    print(
        f"crate boundary check: OK ({len(members)} workspace crates, "
        f"{len(edges)} allowed internal edges)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
