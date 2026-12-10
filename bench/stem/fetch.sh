#!/bin/sh
# Fetch the third-party STEM code the bench/stem drivers link against, at pinned versions, into
# bench/stem/src (git ignores it). Needs network to gitlab.com and files.pythonhosted.org.
#   KiCad libs/kimath + libs/core headers   GPL-3.0-or-later   gitlab.com/kicad/code/kicad
#   Eigen                                   MPL-2.0            gitlab.com/libeigen/eigen
#   ERFA (C, inside the pyerfa sdist)       BSD-3-Clause       pypi.org/project/pyerfa
set -e
cd "$(dirname "$0")"
mkdir -p src && cd src
KICAD=6893479cc6c727112a275d0e3cffa4cffe5b395a
EIGEN=dab850bb5586cfcc6117df9c223ebc5f7c59a71d
PYERFA=2.0.1.5
PYERFA_SHA256=17d6b24fe4846c65d5e7d8c362dcb08199dc63b30a236aedd73875cc83e1f6c0
pin() {  # pin DIR URL SHA [sparse paths...]
  d=$1 url=$2 sha=$3; shift 3
  [ -d "$d/.git" ] || { git init -q "$d"; git -C "$d" remote add origin "$url"; }
  git -C "$d" fetch -q --depth 1 --filter=blob:none origin "$sha"
  [ $# -gt 0 ] && git -C "$d" sparse-checkout set "$@"
  git -C "$d" checkout -q FETCH_HEAD
}
pin kicad https://gitlab.com/kicad/code/kicad.git $KICAD libs/kimath libs/core
pin eigen https://gitlab.com/libeigen/eigen.git $EIGEN
if [ ! -d "pyerfa-$PYERFA" ]; then
  curl -sSfL -o pyerfa.tar.gz \
    "https://files.pythonhosted.org/packages/source/p/pyerfa/pyerfa-$PYERFA.tar.gz"
  echo "$PYERFA_SHA256  pyerfa.tar.gz" | sha256sum -c -
  tar xzf pyerfa.tar.gz && rm pyerfa.tar.gz
fi
echo "fetched into $(pwd)"
