#!/bin/bash
# Script wrapper para executar AnalyseMiRe GUI

cd "$(dirname "$(readlink -f "$0")")" || exit 1
python3 -m gui_desktop "$@"
