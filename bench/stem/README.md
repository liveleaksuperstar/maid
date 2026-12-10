# STEM held-out bench

Three drivers over real open-source scientific code, for measuring maid on code it was not written
against and that nobody wrote for it. Same rule as `bench/heldout` and `bench/diverse`: never tune a
rule, note or prompt on a mistake found here; reproduce it elsewhere and tune there. These sources
must also stay out of every fine-tune corpus (see `bench/finetune`).

| program | third-party code (licence) | driver | what the binary does |
|---|---|---|---|
| `kigeom` | KiCad `libs/kimath`: `SEG`, `trigo`, `EDA_ANGLE`, `math/util` (GPL-3.0-or-later) | `kigeom.cpp` | segment intersection, distance and clearance collision, nearest point and side, rotation about a centre, arc centre from three points, hit test |
| `eigsolve` | Eigen, header-only (MPL-2.0) | `eigsolve.cpp` | reads an n x n system; partial-pivot LU solve and determinant, residual, Householder QR solve, symmetric-positive-definite test by Cholesky |
| `skycalc` | ERFA, the C library in pyerfa's source release; IAU SOFA algorithms (BSD-3-Clause) | `skycalc.c` | UTC calendar to two-part Julian date and back (leap seconds), Earth rotation angle and GMST, angular separation and position angle, J2000 precession |

All three are -O2 builds, as their projects ship. `kigeom` is about 57 functions, `eigsolve` 66 (mostly
Eigen's templates), `skycalc` 37 (only the ERFA routines it calls are linked). Each driver reads
commands from stdin and is commented with its input format, so a grader can check a behaviour claim by
running the `.full` build.

ngspice's sparse solver was planned as a fourth piece; its host (sourceforge) is not reachable from the
build machine, so it waits for a later round.

    bench/stem/fetch.sh            # pinned: KiCad 6893479c, Eigen dab850bb, pyerfa 2.0.1.5 (sha256 checked)
    bench/stem/build.sh [OUTDIR]   # NAME.full (symbols, the answer key) and NAME.strip (what maid reads)

Only the drivers are maid's (Apache-2.0); `fetch.sh` downloads the rest into `src/`, which git ignores.
Prebuilt binaries are published beside each results round so every run reads the same bytes. Grade from
the driver, the fetched third-party source at the pinned commit, and the disassembly kept in the run's
database, as in `bench/heldout/README.md`.
