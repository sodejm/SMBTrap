# SMBTrap
Tools developed to test the Redirect to SMB issue.  These tools are all developed for Python 2.7.
More details about Redirect to SMB can be found in [our white paper](http://cdn2.hubspot.net/hubfs/270968/SPEAR/RedirectToSMB_public_whitepaper.pdf) and in [our blog](http://blog.cylance.com/redirect-to-smb).


Tools
=====
The tools included in this repository are as follows:
 - smbtrap2.py - A low dependency SMB server which only supports authentication.  It logs authentication attempts, as well as attempts to crack them with a very small dictionary in quickcrack.py
 - redirect_server.py - A very simple Redirect to SMB server which simply provides 302 responses to every HTTP request, which redirect to the SMB server supplied on the command line.
 - smbtrap-mitmproxy-inline.py - A small mitmproxy inline script which replaces functionality for redirect_server.py, allowing for greater flexibility.

Dependencies
============
 - impacket
 - bitarray
 - tornado
 - ntpath

## Software bill of materials

[The CycloneDX 1.6 SBOM](sbom.cdx.json) identifies the checked-in application
files by SHA-256 and lists the dependencies named in the README or imported
by those files. It includes the documented Python 2.7 runtime and the legacy
mitmproxy integration. The Python standard library comes with the runtime.

The inventory has incomplete dependency coverage. This repository has no
package manifest or lockfile, so exact package versions and transitive
dependencies are unresolved. The distribution providing the `Crypto`
namespace is also unresolved. The inventory describes source, with no
installed environment or deployment dependencies examined.

When source or dependency information changes, review the source path and
dependency lists in `scripts/sbom.py`, then stage the changed inputs and run:

```sh
python3 scripts/sbom.py
git add sbom.cdx.json
python3 scripts/sbom.py --check
```

The **Verify CycloneDX SBOM** check rejects a missing or stale inventory and
requires new tracked paths to be classified. It uses Git and Python 3 and
does not install dependencies or run SMBTrap.
