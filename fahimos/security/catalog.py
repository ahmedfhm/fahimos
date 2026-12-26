"""Security tool catalog.

Versions, licences and activity were checked against each project's official GitHub repository
and releases on 2026-12-26. `mode` says how FahimOS integrates the tool:

  run     FahimOS runs the CLI in an isolated worker and parses its output
  import  FahimOS parses a report the tool produced elsewhere (heavy servers / daemons)
  export  FahimOS sends results or SBOMs to the tool
  sbom    FahimOS uses the tool to build an inventory
  none    documented, deliberately not integrated (reason given)

`active` tools send traffic to a target and are only allowed against assets in the scope file.
`network` lists what leaves the machine besides the scan target itself.
"""

CHECKED = "2026-12-26"

TOOLS = {
    # ---------------------------------------------------------------- network
    "nmap": dict(section="Network", repo="nmap/nmap", licence="NPSL (Nmap Public Source License)", latest="7.9x (nmap.org)",
                 mode="run", active=True, targets=["host"], binaries=["nmap"], version=["nmap", "--version"],
                 network="none", decision="Primary port and service discovery. TCP connect scan, top 1000 ports, rate-limited; no NSE scripts by default.",
                 install="apt install nmap"),
    "openvas": dict(section="Network", repo="greenbone/openvas-scanner", licence="GPL-2.0 / AGPL-3.0 (gvmd)", latest="v23.54.2",
                    mode="import", active=True, targets=["host"], binaries=[], version=None, network="feed sync (Greenbone)",
                    decision="Full Greenbone stack is a multi-service deployment; FahimOS imports its XML reports instead of embedding it.",
                    install="Greenbone Community Containers; export report as XML → fahimos sec import openvas report.xml"),
    # ------------------------------------------------------------- web & api
    "zap": dict(section="API", repo="zaproxy/zaproxy", licence="Apache-2.0", latest="v2.17.1",
                mode="import", active=True, targets=["url"], binaries=[], version=None, network="add-on updates",
                decision="Java application; run its baseline (passive) scan in Docker and import the JSON report. Nuclei covers fast active checks.",
                install="docker run --rm -v $PWD:/zap/wrk ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t URL -J zap.json"),
    "nuclei": dict(section="API", repo="projectdiscovery/nuclei", licence="MIT", latest="v3.11.1",
                   mode="run", active=True, targets=["url"], binaries=["nuclei"], version=["nuclei", "-version"],
                   network="template download (GitHub) on first run",
                   decision="Primary web/API checks. Intrusive, DoS, fuzz and brute-force templates excluded; rate-limited.",
                   install="fahimos sec install nuclei"),
    # ------------------------------------------------------------------ linux
    "lynis": dict(section="Infrastructure", repo="CISOfy/lynis", licence="GPL-3.0", latest="3.1.7",
                  mode="run", active=False, targets=["local"], binaries=["lynis"], version=["lynis", "show", "version"],
                  network="none", decision="Host hardening audit; complements the built-in checks. Report file parsed.",
                  install="apt install lynis"),
    "openscap": dict(section="Infrastructure", repo="OpenSCAP/openscap", licence="LGPL-2.1", latest="1.4.6",
                     mode="run", active=False, targets=["local"], binaries=["oscap"], version=["oscap", "--version"],
                     network="none", decision="Benchmark compliance (CIS/STIG) when SCAP content is installed; configure datastream and profile.",
                     install="apt install openscap-scanner ssg-debderived (or ssg-base)"),
    "ssh-audit": dict(section="Infrastructure", repo="jtesta/ssh-audit", licence="MIT", latest="v4.0.0",
                      mode="run", active=True, targets=["host"], binaries=["ssh-audit"], version=["ssh-audit", "--help"],
                      network="none", decision="SSH algorithm and CVE audit of in-scope SSH servers.",
                      install="pipx install ssh-audit (or apt install ssh-audit)"),
    # -------------------------------------------------------------- container
    "trivy": dict(section="Infrastructure", repo="aquasecurity/trivy", licence="Apache-2.0", latest="v0.77.0",
                  mode="run", active=False, targets=["path", "repo", "image"], binaries=["trivy"], version=["trivy", "--version"],
                  network="vulnerability DB download (ghcr.io)",
                  decision="Primary scanner for images, filesystems and repos: vulnerabilities, secrets and misconfigurations in one binary.",
                  install="fahimos sec install trivy"),
    "grype": dict(section="Infrastructure", repo="anchore/grype", licence="Apache-2.0", latest="v0.124.0",
                  mode="run", active=False, targets=["path", "repo", "image"], binaries=["grype"], version=["grype", "version"],
                  network="vulnerability DB download",
                  decision="Optional second opinion for vulnerabilities; results merge with Trivy's by CVE + package (no duplicates).",
                  install="fahimos sec install grype"),
    "docker-bench": dict(section="Infrastructure", repo="docker/docker-bench-security", licence="Apache-2.0", latest="v1.6.1 (2023)",
                         mode="run", active=False, targets=["local"], binaries=["docker-bench-security.sh"], version=None,
                         network="none", decision="CIS Docker benchmark. Needs root and the Docker socket; release is old but the script is still maintained.",
                         install="git clone https://github.com/docker/docker-bench-security; run as root"),
    # ------------------------------------------------------------- git & code
    "gitleaks": dict(section="Git", repo="gitleaks/gitleaks", licence="MIT", latest="v8.30.1",
                     mode="run", active=False, targets=["repo", "path"], binaries=["gitleaks"], version=["gitleaks", "version"],
                     network="none", decision="Primary secret scanner (history and files), run with --redact.",
                     install="fahimos sec install gitleaks"),
    "trufflehog": dict(section="Git", repo="trufflesecurity/trufflehog", licence="AGPL-3.0", latest="v3.101.0",
                       mode="run", active=False, targets=["repo", "path"], binaries=["trufflehog"], version=["trufflehog", "--version"],
                       network="none (verification disabled by default; enabling it contacts the secret's provider)",
                       decision="Optional; merges with Gitleaks by file+line. Run as a separate process (AGPL, not linked).",
                       install="fahimos sec install trufflehog"),
    "opengrep": dict(section="Git", repo="opengrep/opengrep", licence="LGPL-2.1", latest="v2.2.0",
                     mode="run", active=False, targets=["repo", "path"], binaries=["opengrep"], version=["opengrep", "--version"],
                     network="rule registry download when using registry configs",
                     decision="Preferred SAST engine (open fork of Semgrep CE, same rules and output).",
                     install="see github.com/opengrep/opengrep releases"),
    "semgrep": dict(section="Git", repo="semgrep/semgrep", licence="LGPL-2.1 (engine; registry rules have their own terms)", latest="v1.190.0",
                    mode="run", active=False, targets=["repo", "path"], binaries=["semgrep"], version=["semgrep", "--version"],
                    network="rule registry download; metrics disabled by FahimOS (--metrics=off)",
                    decision="Used when Opengrep is not installed; same adapter.",
                    install="pipx install semgrep"),
    # ------------------------------------------------------------- dependency
    "osv-scanner": dict(section="Git", repo="google/osv-scanner", licence="Apache-2.0", latest="v2.8.1",
                        mode="run", active=False, targets=["repo", "path"], binaries=["osv-scanner"], version=["osv-scanner", "--version"],
                        network="queries api.osv.dev with package names and versions (use --offline-vulnerabilities to avoid)",
                        decision="Primary lockfile/dependency scanner; merges with Trivy by CVE + package.",
                        install="fahimos sec install osv-scanner"),
    "dependency-track": dict(section="Reports", repo="DependencyTrack/dependency-track", licence="Apache-2.0", latest="5.2.3",
                             mode="export", active=False, targets=[], binaries=[], version=None, network="your Dependency-Track server",
                             decision="Server platform; FahimOS uploads CycloneDX SBOMs to it when configured.",
                             install="Run Dependency-Track; fahimos sec export dependency-track --url … --project …"),
    # --------------------------------------------------------- infrastructure
    "checkov": dict(section="Infrastructure", repo="bridgecrewio/checkov", licence="Apache-2.0", latest="3.4.16",
                    mode="run", active=False, targets=["repo", "path"], binaries=["checkov"], version=["checkov", "--version"],
                    network="none with --skip-download (set by FahimOS)",
                    decision="Primary IaC scanner (Terraform, Kubernetes, Dockerfile, Compose, GitHub Actions…).",
                    install="pipx install checkov"),
    "kics": dict(section="Infrastructure", repo="Checkmarx/kics", licence="Apache-2.0", latest="v2.2.3",
                 mode="run", active=False, targets=["repo", "path"], binaries=["kics"], version=["kics", "version"],
                 network="none (FahimOS disables telemetry)",
                 decision="Optional alternative to Checkov; same findings merge only when rule and location match.",
                 install="docker run checkmarx/kics or release binary"),
    # ------------------------------------------------------------ supply chain
    "syft": dict(section="Reports", repo="anchore/syft", licence="Apache-2.0", latest="v1.58.0",
                 mode="sbom", active=False, targets=["path", "repo", "image"], binaries=["syft"], version=["syft", "version"],
                 network="none", decision="SBOM generator for CycloneDX/SPDX exports; FahimOS falls back to the dpkg inventory without it.",
                 install="fahimos sec install syft"),
    "cosign": dict(section="Infrastructure", repo="sigstore/cosign", licence="Apache-2.0", latest="v3.1.7",
                   mode="run", active=False, targets=["image"], binaries=["cosign"], version=["cosign", "version"],
                   network="registry and Sigstore transparency log",
                   decision="Verifies image signatures against a configured key or identity; unsigned/unverified images become findings.",
                   install="fahimos sec install cosign"),
    # -------------------------------------------------------------------- tls
    "testssl": dict(section="Network", repo="testssl/testssl.sh", licence="GPL-2.0", latest="v3.2.5",
                    mode="run", active=True, targets=["host"], binaries=["testssl.sh", "testssl"], version=["testssl.sh", "--version"],
                    network="none", decision="Primary TLS audit (protocols, ciphers, certificate, known vulnerabilities).",
                    install="git clone --depth 1 https://github.com/testssl/testssl.sh"),
    "sslyze": dict(section="Network", repo="nabla-c0d3/sslyze", licence="AGPL-3.0", latest="7.0.1",
                   mode="run", active=True, targets=["host"], binaries=["sslyze"], version=["sslyze", "--help"],
                   network="none", decision="Optional, faster TLS scan; overlaps testssl.sh, so use one of the two. Separate process (AGPL).",
                   install="pipx install sslyze"),
    # ---------------------------------------------------------------- runtime
    "falco": dict(section="Infrastructure", repo="falcosecurity/falco", licence="Apache-2.0", latest="0.45.2",
                  mode="import", active=False, targets=["local"], binaries=[], version=None, network="none",
                  decision="Kernel-level runtime daemon; FahimOS imports its JSON alerts (json_output) rather than running it.",
                  install="Install Falco; fahimos sec import falco /var/log/falco.json"),
    "wazuh": dict(section="Infrastructure", repo="wazuh/wazuh", licence="GPL-2.0", latest="v5.0.0",
                  mode="import", active=False, targets=["local"], binaries=[], version=None, network="Wazuh manager",
                  decision="SIEM/XDR platform; FahimOS imports alerts.json (level ≥ 7 by default).",
                  install="fahimos sec import wazuh /var/ossec/logs/alerts/alerts.json"),
    # ------------------------------------------------------ vuln management
    "defectdojo": dict(section="Reports", repo="DefectDojo/django-DefectDojo", licence="BSD-3-Clause", latest="3.6.201",
                       mode="export", active=False, targets=[], binaries=[], version=None, network="your DefectDojo server",
                       decision="FahimOS stays the source of truth; findings can be exported in DefectDojo's Generic Findings format or pushed via its API.",
                       install="fahimos sec export defectdojo --output dojo.json"),
    "securecodebox": dict(section="Reports", repo="secureCodeBox/secureCodeBox", licence="Apache-2.0", latest="v5.10.0",
                          mode="import", active=False, targets=[], binaries=[], version=None, network="Kubernetes cluster",
                          decision="Kubernetes scan orchestrator; FahimOS has its own worker pool, so it only imports secureCodeBox findings.json.",
                          install="fahimos sec import securecodebox findings.json"),
}
# Built-in, always available
TOOLS["fahimos"] = dict(section="Infrastructure", repo="ahmedfhm/fahimos", licence="MIT", latest="self", mode="run", active=False,
                        targets=["local"], binaries=[], version=None, network="none",
                        decision="Built-in read-only host checks (SSH, firewall, updates, hardening, Docker, certificates, backups).", install="built in")

SECTIONS = ["Network", "API", "Git", "Infrastructure", "Reports"]

# Tools FahimOS can download itself: GitHub repo, asset name pattern, checksum file pattern, binary inside archive
INSTALLABLE = {
    "trivy": ("aquasecurity/trivy", "trivy_{v}_Linux-{arch64}.tar.gz", "trivy_{v}_checksums.txt", "trivy"),
    "grype": ("anchore/grype", "grype_{v}_linux_{arch}.tar.gz", "grype_{v}_checksums.txt", "grype"),
    "syft": ("anchore/syft", "syft_{v}_linux_{arch}.tar.gz", "syft_{v}_checksums.txt", "syft"),
    "gitleaks": ("gitleaks/gitleaks", "gitleaks_{v}_linux_{archx}.tar.gz", "gitleaks_{v}_checksums.txt", "gitleaks"),
    "osv-scanner": ("google/osv-scanner", "osv-scanner_linux_{arch}", "osv-scanner_SHA256SUMS", None),
    "nuclei": ("projectdiscovery/nuclei", "nuclei_{v}_linux_{arch}.zip", "nuclei_{v}_checksums.txt", "nuclei"),
    "trufflehog": ("trufflesecurity/trufflehog", "trufflehog_{v}_linux_{arch}.tar.gz", "trufflehog_{v}_checksums.txt", "trufflehog"),
    "cosign": ("sigstore/cosign", "cosign-linux-{arch}", "cosign_checksums.txt", None),
}
