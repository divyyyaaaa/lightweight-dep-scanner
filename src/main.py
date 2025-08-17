import os
import json
import requests
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component, ComponentType
from cyclonedx.output import make_outputter, OutputFormat, SchemaVersion
import xml.etree.ElementTree as ET
import sys


OSV_API_URL = "https://api.osv.dev/v1/query"


def parse_requirements(path="requirements.txt"):
    """Parse Python requirements.txt"""
    packages = []
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                if "==" in line:
                    name, version = line.strip().split("==")
                    packages.append({"name": name, "version": version, "ecosystem": "PyPI"})
    return packages


def parse_package_lock(path="package-lock.json"):
    """Parse npm package-lock.json"""
    packages = []
    if os.path.exists(path):
        with open(path) as f:
            data = json.load(f)
        for name, meta in data.get("dependencies", {}).items():
            version = meta.get("version")
            if version:
                packages.append({"name": name, "version": version, "ecosystem": "npm"})
    return packages


def parse_pom(path="pom.xml"):
    """Parse Maven pom.xml"""
    packages = []
    if os.path.exists(path):
        tree = ET.parse(path)
        root = tree.getroot()
        ns = {"mvn": "http://maven.apache.org/POM/4.0.0"}
        for dep in root.findall(".//mvn:dependency", ns):
            group_id = dep.find("mvn:groupId", ns).text
            artifact_id = dep.find("mvn:artifactId", ns).text
            version = dep.find("mvn:version", ns).text
            name = f"{group_id}:{artifact_id}"
            packages.append({"name": name, "version": version, "ecosystem": "Maven"})
    return packages


def query_osv(pkg):
    payload = {
        "package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]},
        "version": pkg["version"]
    }
    r = requests.post(OSV_API_URL, json=payload)
    if r.status_code == 200:
        return r.json().get("vulns", [])
    return []


def main():
    packages = []
    packages += parse_requirements()
    packages += parse_package_lock()
    packages += parse_pom()

    if not packages:
        print("⚠️ No supported dependency files found.")
        return

    bom = Bom()
    high_severity_found = False

    report_html = ["<html><head><title>Vulnerability Report</title></head><body><h1>Dependency Vulnerabilities</h1>"]

    for pkg in packages:
        vulns = query_osv(pkg)
        if vulns:
            print(f"\n❌ {pkg['name']} {pkg['version']} ({pkg['ecosystem']}) has {len(vulns)} vulnerabilities:")
            report_html.append(f"<h2>{pkg['name']} {pkg['version']} ({pkg['ecosystem']})</h2><ul>")
            for v in vulns:
                vuln_id = v.get("id", "UNKNOWN")
                summary = v.get("summary") or "No description available"
                severities = v.get("severity", [])
                print(f"   - {vuln_id}: {summary}")
                for sev in severities:
                    score = sev.get("score")
                    typ = sev.get("type")
                    print(f"     Severity_{typ}: {score}")
                    if "CVSS:3" in str(score) and any(x in score for x in ["H", "C:H/I:H/A:H"]):
                        high_severity_found = True
                report_html.append(f"<li><b>{vuln_id}</b>: {summary}</li>")
            report_html.append("</ul>")

        # Add component to SBOM
        bom.components.add(
            Component(name=pkg["name"], version=pkg["version"], type=ComponentType.LIBRARY)
        )

    # Save SBOM
    outputter = make_outputter(bom, OutputFormat.JSON, SchemaVersion.V1_5)
    with open("sbom.json", "w") as f:
        f.write(outputter.output_as_string())
    print("\n📦 SBOM saved to sbom.json")

    # Save HTML report
    report_html.append("</body></html>")
    with open("report.html", "w") as f:
        f.write("\n".join(report_html))
    print("📊 HTML report saved to report.html")

    # CI/CD enforcement
    if high_severity_found:
        print("\n🚨 High severity vulnerability detected! Failing build...")
        sys.exit(1)


if __name__ == "__main__":
    main()

