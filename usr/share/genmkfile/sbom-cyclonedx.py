#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-assisted.

## Generates an SBOM for a package in CycloneDX format, and outputs it to
## stdout.

import json
import os
import sys
import subprocess
from datetime import datetime, timezone

from cyclonedx.model import Property
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentScope, ComponentType
from cyclonedx.model.license import LicenseAcknowledgement, LicenseExpression
from cyclonedx.output.json import JsonV1Dot6
from packageurl import PackageURL


def deb_component(name, version=None, scope=None):
    purl = PackageURL(type="deb", namespace="debian", name=name, version=version)
    ## Prevent a bom-ref conflict when a dependency is both an "excluded" build
    ## dep and a "required" runtime dep.
    if scope is ComponentScope.EXCLUDED:
        bom_ref_purl = PackageURL(type="deb", namespace="debian", name=name, version=version, qualifiers={"build-dep": "true"})
        bom_ref = bom_ref_purl.to_string()
    else:
        bom_ref = purl.to_string()
    ## debsbom considers all Debian packages to be "libraries" regardless of
    ## the section they are located in, so we do the same.
    return Component(
        name=name,
        version=version,
        type=ComponentType.LIBRARY,
        bom_ref=bom_ref,
        purl=purl,
        scope=scope,
    )


def reuse_used_licenses():
    ## Match make-helper-one.bsh reuse-lint detection: a regular REUSE.toml OR
    ## .reuse/dep5 file (isfile mirrors the shell's 'test -f').
    if not (os.path.isfile("REUSE.toml") or os.path.isfile(".reuse/dep5")):
        return []
    result = subprocess.run(
        ["reuse", "--root", ".", "lint", "--json"],
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    try:
        report = json.loads(result.stdout)
    except json.JSONDecodeError:
        sys.exit(
            "sbom-cyclonedx.py: 'reuse lint --json' produced no parseable output "
            f"(exit {result.returncode}): {result.stderr.strip()}"
        )
    return sorted(set(report["summary"]["used_licenses"]))


def used_licenses_expression():
    ## FIXME: summary.used_licenses is a flat SPDX-id list, so a
    ## "GPL-2.0-only WITH Classpath-exception-2.0" is split into two symbols
    ## and re-joined as an invalid "<exception> AND <license>". A faithful
    ## expression needs reuse's per-file license data, not the summary.
    return " AND ".join(reuse_used_licenses())


def main():
    ## '--print-license-expression': emit the tree's SPDX license expression
    ## (consumed by the make-helper-one.bsh SBOM .license sidecar) and nothing
    ## else, so the sidecar and this SBOM document declare the SAME
    ## source-derived id instead of a hard-coded literal.
    if "--print-license-expression" in sys.argv[1:]:
        print(used_licenses_expression())
        return

    binpkg = os.environ["BINPKG"]
    version = os.environ["VERSION"]
    ## Split on any whitespace: a Debian package name cannot contain whitespace,
    ## so a stray tab/space from the upstream filter cannot leak into a component.
    deps = os.environ["DEPS"].split()
    build_deps = os.environ.get("BUILD_DEPS", "").split()
    section = os.environ.get("SECTION", "")
    source_date_epoch = os.environ.get("SOURCE_DATE_EPOCH", "")

    bom = Bom()
    bom.serial_number = None
    if source_date_epoch:
        bom.metadata.timestamp = datetime.fromtimestamp(
            int(source_date_epoch), tz=timezone.utc
        )
    else:
        bom.metadata.timestamp = None

    root = deb_component(binpkg, version)
    bom.metadata.component = root

    ## Prefer the expression the caller (make_sbom) computed from the pristine
    ## tree, so the SBOM document and its .license sidecar share one value and
    ## cannot diverge; fall back to computing it for a standalone invocation.
    license_expression = os.environ.get("SBOM_LICENSE_EXPRESSION")
    if license_expression is None:
        license_expression = used_licenses_expression()
    if license_expression:
        root.licenses.add(
            LicenseExpression(
                value=license_expression,
                acknowledgement=LicenseAcknowledgement.DECLARED,
            )
        )
    if section:
        root.properties.add(Property(name="section", value=section))

    bom.metadata.properties.add(
        Property(
            name="genmkfile:sbom:source",
            value=(
                "debian/control top-level dependencies (Pre-Depends, Depends, "
                "Build-Depends)"
            ),
        )
    )

    dep_components = [deb_component(dep) for dep in deps]
    for dep_component in dep_components:
        bom.components.add(dep_component)
    bom.register_dependency(root, dep_components)

    ## Build dependencies aren't necessarily called but are used in the package
    ## supply chain, so they are considered "excluded" in CycloneDX terms.
    for build_dep in build_deps:
        bom.components.add(deb_component(build_dep, scope=ComponentScope.EXCLUDED))

    ## Generate SBOM json and normalize it.
    document = json.loads(JsonV1Dot6(bom).output_as_string(indent=2))
    print(json.dumps(document, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
