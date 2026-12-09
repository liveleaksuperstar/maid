"""maid's side of the dynamic-analysis sandbox (docs/SANDBOX.md).

maid never runs a sample itself. This package only:

- decides whether a sample may be sent at all (gate.py: the user's grants, the drill allowlist,
  the escape-indicator scan of indicators.py, the tier);
- writes a size-capped job (jobspec.py) and sends it one way (diode.py);
- receives a results bundle one way, parses it as hostile input in a confined child process
  (bundle.py, ingest.py) and stores what it says as dyn.* evidence with its provenance.

The detonation host's own code (job receiver, pre-flight checks, firewall rules, VMM launcher,
tripwires, result packer) lives in the separate package `maidhost`, written independently, so a
bug in one side's checks is not the same bug in the other's (SANDBOX.md, principle 2).
"""
