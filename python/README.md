# Honey Encryption Python kit

`recover(oracle) -> bytes` receives one fresh known-card/target pair under a shared
password. Call `oracle.info()` once, compare `known_card` with the aligned
`known_candidates`, then spend the single `oracle.decrypt(password)` call on the
matching dictionary entry. Return exactly sixteen ASCII card digits.

Run the reference solution and tests from this directory's parent:

```sh
python3 -m unittest discover -s python/tests -v
python3 python/run_game.py python/solutions/known_pair.py --trials 3
```

The kit uses only the Python standard library. Its 100-iteration PBKDF2 setting is
deliberately a browser-teaching parameter, not production password protection, and
all generated cards use the reserved `400000` test prefix.
