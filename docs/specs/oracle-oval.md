# Oracle Linux OVAL advisories

## Problem
OSV has no Oracle Linux ecosystem. Before this change, OL hosts got only the CVEs that `dnf updateinfo`
lists for pending updates. Many of those had no CVSS score or summary, and labrat could never report
"open" vulnerabilities on them.

## Source
`https://linux.oracle.com/security/oval/com.oracle.elsa-ol{major}.xml.bz2`. It is one file per major
release: about 4 MB compressed and 80 MB of XML for OL9, holding ELSA, ELBA and ELEA definitions. Each
definition gives:
- the advisory ID, URL, title and severity;
- the CVEs it fixes, with Oracle's CVSS v3 score and vector;
- a criteria tree. Its comments say "Oracle Linux N is installed", "Oracle Linux arch is X" and
  "<package> is earlier than <epoch:version-release>".

## Design
- `vuln.Client.oracleIndex` downloads and stream-parses the feed for the host's major release and caches it
  in memory for 12 hours. One mutex covers downloads, so concurrent scans share one fetch. If a refresh
  fails, labrat keeps the stale index and adds a warning.
- Matching (`oracleLinks`):
  - The newest installed EVR per (name, arch) is compared with each fix, so older kernels left installed
    don't count.
  - The host's architecture is the most common arch among its arch-specific packages. Fixes for other
    architectures are skipped.
  - ksplice (`ksplice` in the release, epoch 2) and FIPS (`_fips`, epoch 10) fixes apply only to installed
    builds of the same flavor.
  - If installed < fixed, the vuln is "fixed" when the pending update's candidate is ≥ the fixed version,
    and "open" otherwise.
  - Links use the advisory's CVEs, or the advisory ID when it lists none. CVEs from dnf are linked first.
- Enrichment (`enrichOracle`): after the OSV detail lookup, a missing CVSS score, summary, severity or URL
  is filled from the feed and saved.
- `CompareRPM` is a port of rpm's `rpmvercmp`, including `~` and `^`.
