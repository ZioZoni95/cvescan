from cvescan import cvss3_score, dpkg_packages, apk_packages, ecosystem, severity

assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
assert cvss3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
assert cvss3_score("CVSS:4.0/AV:N") is None
assert severity({"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}) == ("CRITICAL", 9.8)
assert severity({}) == ("UNKNOWN", None)

dpkg = """Package: libssl3
Status: install ok installed
Source: openssl (3.0.11-1~deb12u2)
Version: 3.0.11-1~deb12u2+b1
Description: x
 continuation: line

Package: gone
Status: deinstall ok config-files
Version: 1

Package: bash
Status: install ok installed
Version: 5.2-1
"""
assert dpkg_packages(dpkg) == {("openssl", "3.0.11-1~deb12u2"): {"libssl3"}, ("bash", "5.2-1"): {"bash"}}
assert apk_packages("P:libcrypto3\nV:3.1.0-r0\no:openssl\n\nP:musl\nV:1.2-r0\n") == \
    {("openssl", "3.1.0-r0"): {"libcrypto3"}, ("musl", "1.2-r0"): {"musl"}}
assert ecosystem({"ID": "ubuntu", "VERSION_ID": "22.04"}) == "Ubuntu:22.04:LTS"
assert ecosystem({"ID": "alpine", "VERSION_ID": "3.22.1"}) == "Alpine:v3.22"
assert ecosystem({"ID": "debian", "VERSION_ID": "12"}) == "Debian:12"
print("ok")

# --- Wolfi/Chainguard + binari Go ---
from cvescan import go_buildinfo, collect, GO_MAGIC

assert ecosystem({"ID": "wolfi", "VERSION_ID": "20230201"}) == "Wolfi"


def uvarint(n):
    out = b""
    while n >= 0x80:
        out += bytes([n & 0x7F | 0x80])
        n >>= 7
    return out + bytes([n])


mod = ("path\texample.com/app\nmod\texample.com/app\t(devel)\t\n"
       "dep\tgolang.org/x/net\tv0.17.0\th1:x\n"
       "dep\tgithub.com/foo/bar\tv1.0.0\th1:y\n=>\tgithub.com/fork/bar\tv1.0.1\th1:z\n"
       "dep\tgithub.com/local/x\tv0.1.0\t\n=>\t../x\t\n")
mod = "0" * 16 + mod + "1" * 16
binary = b"\x7fELF junk" * 100 + GO_MAGIC + bytes([8, 2]) + b"\0" * 16 + \
    uvarint(9) + b"go1.22.3 " + uvarint(len(mod)) + mod.encode() + b"tail"
ver, mods = go_buildinfo(binary)
assert ver == "go1.22.3 ", ver
assert mods == {"golang.org/x/net": "v0.17.0", "github.com/foo/bar": "v1.0.1"}, mods
assert go_buildinfo(b"no go here") is None

osr, pkgs = collect({"etc/os-release": 'ID=wolfi\nPRETTY_NAME="Wolfi"\n',
                     "usr/lib/apk/db/installed": "P:glibc\nV:2.38-r1\n",
                     "app/bin": ("go1.22.3", {"golang.org/x/net": "v0.17.0"})})
assert pkgs == {("Wolfi", "glibc", "2.38-r1"): {"glibc"}, ("Go", "stdlib", "1.22.3"): {"app/bin"},
                ("Go", "golang.org/x/net", "v0.17.0"): {"app/bin"}}, pkgs
print("ok go/wolfi")
from cvescan import severity_aliases
assert severity_aliases({"aliases": ["CVE-1", "BIT-x-1", "GHSA-a"]}) == ["GHSA-a", "BIT-x-1", "CVE-1"]
assert severity({"database_specific": {"severity": "High"}}) == ("HIGH", None)
assert severity({"database_specific": {"severity": "MODERATE"}}) == ("MEDIUM", None)
print("ok aliases")

# --- severità vendor e piano di correzione ---
from cvescan import vendor_severity, fix_plan
v = {"affected": [{"package": {"name": "glibc", "ecosystem": "Debian:13"}, "ecosystem_specific": {"urgency": "unimportant"}}]}
assert vendor_severity(v, "glibc", "Debian:13") == "LOW"
assert vendor_severity(v, "glibc", "Debian:12") is None
row = lambda **k: {"id": "X", "eco": "Go", "where": ["app"], "fixed": "", **k}
plan = fix_plan({"image": "i", "os": "Distroless", "pkg_manager": None}, [
    row(id="A", pkg="stdlib", fixed="1.25.10"), row(id="B", pkg="stdlib", fixed="1.25.9"),
    row(id="C", pkg="golang.org/x/net", fixed="0.38.0"), row(id="D", pkg="golang.org/x/net", fixed="0.40.0"),
    row(id="E", eco="Debian:13", pkg="openssl", where=["libssl3t64"], fixed="3.5.1-1"), row(id="F", pkg="x/y")])
assert "go get toolchain@go1.25.10" in plan, plan
assert "go get golang.org/x/net@v0.40.0" in plan, plan
assert any("distroless" in l for l in plan) and any("libssl3t64" in l for l in plan)
assert plan[-1] == "# Senza fix disponibile (1): F"
plan = fix_plan({"image": "i", "os": "Debian", "pkg_manager": "apt"}, [row(eco="Debian:13", pkg="openssl", where=["libssl3t64", "openssl"], fixed="1")])
assert "RUN apt-get update && apt-get install -y --only-upgrade libssl3t64 openssl && rm -rf /var/lib/apt/lists/*" in plan
print("ok fix")
