# Roadmap

Ordered by value. Effort figures are judgment, not measurement.

## Phase 1 - make the MVP true on real devices (now)

1. **Verify every profile without a hardware lab.** There is no physical
   device access, so verification has three sources, in this order:
   - *Vendor virtual editions* under evaluation or trial licences - VM-Series,
     FortiGate-VM, NetScaler VPX, ASAv, Catalyst 8000V (or Cisco Modeling
     Labs), vSRX, BIG-IP VE, CloudGuard. Check each vendor's current terms;
     they change. These confirm prompts, pagers, command syntax and output
     shape, which is most of what is unverified today.
   - *Sanitized replay captures* contributed by responders (see
     CONTRIBUTING.md). A capture from a real appliance becomes a fixture and can
     raise a step's confidence.
   - *Vendor documentation* with a published output sample, which is what most
     `high` ratings rest on now.
   What a virtual edition cannot show - hardware-specific paths, appliance-only
   filesystems, Ivanti and SonicWall SMA behaviour without a VA - stays
   `medium` or `low` until a capture confirms it. Record each correction in
   `docs/VERIFICATION.md`.
2. **TSF parser.** Map the PAN-OS tech support file layout so packs can target
   known paths instead of broad globs, and list which persistence locations the
   TSF does *not* carry.
3. **Baseline corpus tooling.** `edge-triage baseline` to build `{path: sha256}`
   from a known-good device of the same build, signed, versioned per build. This
   is the long-term maintenance cost of the project.
4. **CACAO playbook** for "edge device suspected compromised": preflight →
   collect → ingest → analyze → decide on break-glass → containment, wired to
   these commands. Reuse the validator from the sibling toolkit.

## Phase 2 - breadth

- Profiles for SonicWall (TSR + image mode) and FortiManager. Check Point, F5,
  Juniper and IOS XE landed in 0.3.0. SMA 1000 (EDGE-0011) has a read-only
  profile since 0.18.1, unvalidated: a contributed capture or an 8200v
  evaluation would confirm its prompt, whether SFTP is offered, and the paths
  on releases after Volexity's.
- Packs still missing: Junos Evolved PTX (CVE-2026-21902, once primary
  indicators exist). J-Web and IOS XE SNMP landed in 0.6.0 at low confidence;
  raise them when a second source or Juniper's own advisory is read.
- KEV CVEs with no published indicator (listed in `VERIFICATION.md`): revisit
  each quarter for new vendor or researcher indicators.
- PAN-OS XML API transport, so collection works where SSH is disabled.
- Dissect-based image ingestion for NetScaler and SonicWall, producing the same
  `files/` view the analyzer already reads.
- Ivanti October 2026 (UTA0576): `EDGE-PACK-0026` covers `/data/.icscap`
  tooling and leftover payloads; still missing are the `/tmp/*.py` and `*.json`
  staging names (read only through a summariser) and debuglog / audit.log gaps,
  which need the off-box copy.

## Phase 3 - analysis

- Off-box correlation: syslog forwarding gaps, NetFlow to and from the
  management plane, IdP and AD events tied to the device's addresses. The
  hunts in `artifacts/hunts/` describe these by hand. 0.14.0 added the first
  coded one: `analyze --forwarded` compares the SIEM's copy of the device's
  syslog with the logs on the box (EDGE-HUNT-0027) and lists stream gaps
  (EDGE-HUNT-0009). 0.15.0 tests those gaps against `--activity`: what the
  device did, from any source it does not control (sign-ins, the next
  firewall's sessions, flows), so NetFlow is not required. Next:
  device-sourced transfers, against exported data.
- Traffic-log leads (`edge-triage traffic`, 0.20.0): thresholds are tested on
  synthetic data only. Next: a contributed, sanitized export from a real
  network to measure how many benign pairs they flag, and headerless syslog
  exports.
- SonicWall SonicOS (0.19.0) has no collection profile. Next: run `no cli
  pager session` and the read-only `show` commands on an NSv virtual firewall,
  confirm the pager change is not saved, and write the profile from that. A
  contributed, sanitized System Logs CSV export would also pin the file layout
  the packs assume.
- Memory images (0.17.0): the packs' string-only YARA rules, the operator's
  memory rules and the published network indicators run over every image, and
  Volatility 3 runs with operator-supplied symbols, unscored. 0.17.1 added the
  publishers' own memory and core-dump rules for Cisco ASA (NCSC, CISA) and
  Ivanti (Volexity); 0.17.2 added PAN-OS (Volexity) and pointed NetScaler at
  NCSC-NL's EUPL rules, so 20 pack rules run on memory. 0.18.0 added the
  SonicWall SMA 1000 platform with Volexity's UTA0533 rules, so 25 do. Next:
  parsers for Volatility outputs once they are pinned against a real appliance
  image.
- Mandiant's FRAMESTING rule (left out: its published string is ambiguous) once
  Mandiant's own copy of the rule can be read without the blog's line wrapping.
- A real or replayed FortiOS `diagnose sys process dump` capture to pin the
  PEERSTITCH map parser, and PIDs resolved from the process listing rather than
  supplied by the operator.
- Clock-skew correction applied to every timeline row, using the V0 clock step.
- Plaso / Timesketch export.
- Evaluate the LLM brief against the fixture corpus before anyone relies on it.

## Ongoing

- New-CVE packs within days of a public advisory.
- Quarterly re-verification of every profile against current releases.
