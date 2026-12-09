"""Code for the detonation host (docs/SANDBOX.md): the side of the sandbox that runs samples.

It is written separately from maid's own sandbox package and imports nothing from it, so that the
two sides check each other with different code (SANDBOX.md, principle 2): a job maid wrote is
checked again here, and a bundle written here is checked again by maid.

Modules: receiver (jobs in), preflight (refuse to start unless the host is in its safe state),
netrules (nftables per run), firecracker (T1 microVM config and jailer argv), launch (the only
place that starts a process), tripwire (host alarms and kill levels K1/K2), heartbeat (liveness to
the monitor box, and the monitor's watchdog), packer (results out), drills (benign escape tests).
"""
