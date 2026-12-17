#!/bin/sh
set -eu

python3 -m unittest discover -s python/tests -v
python3 python/run_game.py python/solutions/known_pair.py --trials 3
