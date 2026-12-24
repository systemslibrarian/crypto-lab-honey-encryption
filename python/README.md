# Honey Encryption Challenge: the Python kit

The same game as the Challenge on the Honey Encryption page, on your own computer.
You need Python 3.10 or newer and nothing else.

## Start here

Run these commands in this folder:

```sh
python3 run_game.py starters/recover.py          # the starter: it guesses a password
python3 run_game.py my_attack.py --trials 20     # your own program, in a new file
python3 -m unittest discover -s tests            # the kit's own tests
```

## The game

Two cards were encrypted with the same password. The password is one of 32 in a list
that you get. You know the first card, and you want the second one, the target card.

With honey encryption, every password turns a ciphertext into a card with a correct check
digit. So a card that looks right proves nothing about the password.

- Write `def recover(oracle) -> bytes:`.
- `oracle.info()` returns a dict. Call it once. It holds:
  - `dictionary`: the 32 passwords, as text;
  - `known_card`: the real card in the first ciphertext, as 16 bytes;
  - `known_candidates`: 32 cards; `known_candidates[i]` is the card that `dictionary[i]`
    gives for the first ciphertext;
  - `known_ciphertext` and `target_ciphertext`: dicts with the 16-byte salt `R` and the
    8-byte value `C2`;
  - `card_bytes`, `dictionary_size`, `decrypt_budget` and `side_information`: the numbers
    of the game, and one sentence about the known pair.
- `oracle.decrypt(password)` returns the card that this password gives for the target
  ciphertext, as 16 bytes. Call it once.
- Return the target card as 16 digits in bytes, for example `b"4000001234567899"`.

## How a game is won

You win when your program called `info` once and `decrypt` once, the password it used is
the shared one, and the card it returns is the target card. Every game has a new password
from the same list, two new cards and new random values, drawn with Python's `secrets`
module. A program that picks a password without looking at the known pair wins with
probability 1/32.

These end the game and the whole batch as an error, never as a win or a loss, even when
your program catches the error:

- a second call to `info` or to `decrypt`, or an argument for `info`;
- `decrypt` with something that is not a str, or with a password outside the list;
- an answer that is not bytes (a bytearray or a list of byte values is fine), not exactly
  16 digits, or a card with a wrong check digit;
- a game that takes longer than 4 seconds, or a program that raises an error.

Only oracle calls are counted. Your program may do its own calculations with the two
ciphertexts; the functions in `oracle.py` show how the scheme works.

Before you run, predict: how often does the starter win? And how likely is it that a wrong
password gives exactly the known card, when there are 1,000,000,000 possible cards?

## What is in the kit

- `starters/recover.py`: the page's starter. Start from it.
- `solutions/known_pair.py`: the page's worked attack. Try the Challenge yourself first.
- `run_game.py`: plays new games and counts the wins. As on the page, your program runs in
  a separate Python process. It gets an `oracle` with `info` and `decrypt` and nothing
  else; the password and the target card stay in the `run_game.py` process.
- `oracle.py`: the game and the honey encryption, the same scheme as on the page. PBKDF2
  uses only 100 iterations so that the page's experiments finish quickly. That is far too few to
  protect a real password. All cards use the fixed test prefix `400000`.
- `labkit/helpers.py`: the helpers that the page gives every program (`hex`, `xor`,
  `blocks`, `concat`, `equal`, `complement`, `fill`).
- `fixtures/`: one fixed game, the words of every result and refusal, and a list of calls
  and answers that the page's tests and the kit's tests both play.
- `tests/test_kit.py`: the kit's tests.
