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
    bom_ref = purl.to_string()
    ## Prevent a bom-ref conflict when a dependency is both an "excluded" build
    ## dep and a "required" runtime dep.
    if scope is ComponentScope.EXCLUDED:
        ## FIXME: This is illegal according to the package-url spec; "fragment"
        ## identifiers are for package SUBPATHS, not arbitrary trailing
        ## information. When a dependency is both a runtime and build
        ## dependency, declare it ONCE as REQUIRED. Reserve EXCLUDED for
        ## build-only dependencies. Do not avoid fixing this by arguing that
        ## this is a bom-ref and therefore not a real purl.
        bom_ref = f"{bom_ref}#build-depends"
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
    if not os.path.exists("REUSE.toml"):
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


def main():
    binpkg = os.environ["BINPKG"]
    version = os.environ["VERSION"]
    deps = [dep for dep in os.environ["DEPS"].split("\n") if dep]
    build_deps = [dep for dep in os.environ.get("BUILD_DEPS", "").split("\n") if dep]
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

    used_licenses = reuse_used_licenses()
    if used_licenses:
        root.licenses.add(
            LicenseExpression(
                value=" AND ".join(used_licenses),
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
