"""Tests of the take-home kit: the same game, rules, refusals and results as the page.

Run them from the kit's folder with:  python3 -m unittest discover -s tests
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import oracle  # noqa: E402
import run_game  # noqa: E402
from oracle import (  # noqa: E402
    CARD_BYTES, DECRYPT_BUDGET, DICTIONARY_SIZE, INFO_BUDGET,
    Game, GameError, _decode, _encode, _pad, card_from_account, luhn_valid,
)


def _json(name: str):
    return json.loads((ROOT / "fixtures" / name).read_text(encoding="utf-8"))


WORDS = _json("messages.json")
ERRORS = WORDS["errors"]
DETAILS = WORDS["details"]
FIXTURE = _json("known-pair.json")
CASES = _json("decisions.json")["cases"]
SOLUTION = (ROOT / "solutions" / "known_pair.py").read_text(encoding="utf-8")
STARTER = (ROOT / "starters" / "recover.py").read_text(encoding="utf-8")
# The kit's first starter: programs built on it must keep working.
OLD_STARTER = 'def recover(oracle) -> bytes:\n    info = oracle.info()\n    return oracle.decrypt(info["dictionary"][0])\n'


def fixture_game() -> Game:
    return Game.from_fixture(FIXTURE)


def program(body: str) -> str:
    return "def recover(oracle) -> bytes:\n" + "".join(f"    {line}\n" for line in body.splitlines())


def play(source: str, game: Game | None = None, time_limit: float = run_game.TIME_LIMIT) -> oracle.Outcome:
    with run_game.Runner(source, time_limit) as runner:
        return runner.play(game or fixture_game())


def stopped(source: str, game: Game | None = None, time_limit: float = run_game.TIME_LIMIT) -> str:
    try:
        play(source, game, time_limit)
    except run_game.GameStopped as stop:
        return str(stop)
    raise AssertionError("the game should have stopped")


class Contract(unittest.TestCase):
    def test_contract_constants(self) -> None:
        self.assertEqual(
            (CARD_BYTES, DICTIONARY_SIZE, INFO_BUDGET, DECRYPT_BUDGET),
            (16, 32, 1, 1),
        )
        self.assertEqual(run_game.TIME_LIMIT, 4.0)

    def test_fixture_reproduces_the_browser_relation(self) -> None:
        fixture = FIXTURE
        password = fixture["dictionary"][fixture["true_index"]]
        known_seed = int(fixture["known_C2_hex"], 16) ^ _pad(
            password, bytes.fromhex(fixture["known_R_hex"]),
        )
        target_seed = int(fixture["target_C2_hex"], 16) ^ _pad(
            password, bytes.fromhex(fixture["target_R_hex"]),
        )
        self.assertEqual(_decode(known_seed), fixture["known_account"])
        self.assertEqual(_decode(target_seed), fixture["target_account"])
        self.assertEqual(card_from_account(fixture["target_account"]).decode(), fixture["target_card"])

    def test_every_password_gives_the_fixture_cards(self) -> None:
        info = fixture_game().info()
        self.assertEqual([card.decode() for card in info["known_candidates"]], FIXTURE["known_candidates"])
        self.assertEqual(
            [fixture_game().decrypt(password).decode() for password in FIXTURE["dictionary"]],
            FIXTURE["target_candidates"],
        )
        self.assertTrue(all(luhn_valid(card.encode()) for card in FIXTURE["target_candidates"]))
        self.assertTrue(luhn_valid(card_from_account(0)))

    def test_encoder_inverts_at_both_ends(self) -> None:
        for account in (0, 1, 123456789, 999999999):
            for _ in range(20):
                self.assertEqual(_decode(_encode(account)), account)

    def test_info_gives_only_the_public_values(self) -> None:
        info = fixture_game().info()
        self.assertEqual(sorted(info), [
            "card_bytes", "decrypt_budget", "dictionary", "dictionary_size", "known_candidates",
            "known_card", "known_ciphertext", "side_information", "target_ciphertext",
        ])
        self.assertEqual(info["known_card"], FIXTURE["known_card"].encode())
        self.assertEqual(info["known_ciphertext"]["C2"].hex(), FIXTURE["known_C2_hex"])
        self.assertEqual(info["target_ciphertext"], {
            "R": bytes.fromhex(FIXTURE["target_R_hex"]), "C2": bytes.fromhex(FIXTURE["target_C2_hex"]),
        })
        self.assertEqual(info["side_information"], WORDS["side_information"])
        self.assertNotIn(FIXTURE["target_card"], repr(info))

    def test_fresh_secrets_for_every_game(self) -> None:
        games = [Game() for _ in range(64)]
        self.assertGreater(len({game._true_password for game in games}), 8)
        for name in ("_known_account", "_target_account", "_known", "_target"):
            self.assertEqual(len({getattr(game, name) for game in games}), 64, name)
        with mock.patch.object(oracle, "randbelow", side_effect=RuntimeError("secrets was used")):
            with self.assertRaisesRegex(RuntimeError, "secrets was used"):
                Game()


class Decisions(unittest.TestCase):
    """fixtures/decisions.json: the page's tests play the same cases."""

    def test_every_shared_case(self) -> None:
        self.assertGreaterEqual(len(CASES), 40)
        for case in CASES:
            with self.subTest(case["name"]):
                game = fixture_game()
                try:
                    for method, argument in case["calls"]:
                        getattr(game, method)(run_game.decode(argument))
                    outcome = game.finish(run_game.decode(case["answer"]))
                except GameError as error:
                    self.assertIn("error", case, f"unexpected refusal: {error}")
                    expected = ERRORS[case["error"]]
                    for name, value in case.get("fill", {}).items():
                        expected = expected.replace("{" + name + "}", value)
                    self.assertEqual(str(error), expected)
                    # The first broken rule ends the game.
                    for again in (game.info, game.decrypt, lambda: game.finish(FIXTURE["target_card"].encode())):
                        with self.assertRaisesRegex(GameError, re.escape(ERRORS["shared_ended"])):
                            again()
                    continue
                self.assertNotIn("error", case)
                self.assertEqual(outcome.won, case["won"])
                self.assertEqual(outcome.title, WORDS["titles"]["won" if case["won"] else "lost"])
                self.assertEqual(outcome.detail, DETAILS[case["detail"]].replace("{card}", FIXTURE["target_card"]))
                for name, value in case["record"].items():
                    self.assertEqual(outcome.record[name], value, name)

    def test_a_finished_game_is_closed(self) -> None:
        game = fixture_game()
        game.finish(FIXTURE["target_card"].encode())
        for again in (game.info, game.decrypt, lambda: game.finish(FIXTURE["target_card"].encode())):
            with self.assertRaisesRegex(GameError, re.escape(ERRORS["shared_ended"])):
                again()


class Programs(unittest.TestCase):
    """Whole programs through the runner: the page's separation, conversions and limits."""

    def test_known_solution_recovers_fixture_and_fresh_games(self) -> None:
        for game in (fixture_game(), Game(), Game()):
            outcome = play(SOLUTION, game)
            self.assertTrue(outcome.won)
            self.assertTrue(outcome.record["exact_card"])
            self.assertTrue(outcome.record["known_pair_matched"])
            self.assertTrue(outcome.record["target_independently_decrypted"])

    def test_first_password_wins_exactly_1_of_the_32_passwords(self) -> None:
        for source in (STARTER, OLD_STARTER):
            wins = []
            with run_game.Runner(source) as runner:
                for index in range(DICTIONARY_SIZE):
                    draws = iter((index, 123456789, 987654321))

                    def first_draws(bound: int) -> int:
                        return next(draws, 0)  # after the three secrets, the encoder's own draws

                    with mock.patch.object(oracle, "randbelow", first_draws):
                        game = Game()
                    self.assertEqual(game._true_password, game._dictionary[index])
                    wins.append(runner.play(game).won)
            self.assertEqual(wins, [True] + [False] * (DICTIONARY_SIZE - 1))

    def test_program_sees_only_info_and_decrypt(self) -> None:
        for name in ("_true_password", "true_password", "_target_account", "target_account", "_game", "__self__"):
            self.assertIn(f"The oracle has no method '{name}'", stopped(program(f"return oracle.{name}")))
        self.assertIn("The oracle is read-only.", stopped(program("oracle.info_calls = 1\nreturn b''")))
        self.assertIn("has no attribute '__self__'", stopped(program("return oracle.info.__self__")))

    def test_game_is_not_in_the_program_process(self) -> None:
        # Newer Pythons also list their own table of names here ({'_x': '_x', ...}); that is not a game.
        source = program(
            "import gc, sys\n"
            "info = oracle.info()\n"
            "oracle.decrypt(info['dictionary'][0])\n"
            "found = [o for o in gc.get_objects() if type(o).__name__ in ('Game', 'Runner')\n"
            "         or (isinstance(o, dict) and isinstance(o.get('_true_password'), str)\n"
            "             and o['_true_password'] != '_true_password')]\n"
            "frame = sys._getframe()\n"
            "while frame:\n"
            "    found += [v for v in frame.f_locals.values() if type(v).__name__ == 'Game']\n"
            "    frame = frame.f_back\n"
            "if found:\n"
            "    raise RuntimeError('found the game')\n"
            "return b'4000001234567899'"
        )
        self.assertFalse(play(source).won)
        # The same search does find a game that lives in its own process.
        scope: dict = {}
        exec(source, scope)
        local = fixture_game()
        with self.assertRaisesRegex(RuntimeError, "found the game"):
            scope["recover"](local)

    def test_changing_modules_does_not_change_the_game(self) -> None:
        source = (
            "import os, secrets, oracle as kit\n"
            "kit.randbelow = secrets.randbelow = lambda n: 0\n"
            "os.urandom = lambda n: bytes(n)\n"
            "kit.DECRYPT_BUDGET = 32\nkit.luhn_valid = lambda card: True\n"
        )
        first = source + program("info = oracle.info()\nreturn oracle.decrypt(info['dictionary'][0])")
        self.assertFalse(play(first).won)
        twice = source + program("info = oracle.info()\nfor p in info['dictionary']:\n    card = oracle.decrypt(p)\nreturn card")
        self.assertEqual(stopped(twice), ERRORS["shared_over_budget"].replace("{count}", "2"))

    def test_first_broken_rule_ends_the_game_even_when_caught(self) -> None:
        rest = "info = oracle.info()\ni = info['known_candidates'].index(info['known_card'])\nreturn oracle.decrypt(info['dictionary'][i])"
        self.assertTrue(play(program(rest)).won)
        caught = "try:\n    oracle.decrypt(5)\nexcept Exception:\n    pass\n"
        self.assertEqual(stopped(program(caught + rest)), ERRORS["decrypt_type"])
        # An error raised in the program's own process (a number too large to send) counts too.
        self.assertIn("too large to send", stopped(program(caught.replace("5", "2**60") + rest)))

    def test_answers_are_judged_by_their_content(self) -> None:
        find = "info = oracle.info()\ni = info['known_candidates'].index(info['known_card'])\ncard = oracle.decrypt(info['dictionary'][i])\n"
        for answer in ("bytearray(card)", "memoryview(card)", "list(card)", "tuple(card)"):
            self.assertTrue(play(program(find + f"return {answer}")).won, answer)
        sneaky = (
            "class Same(bytes):\n    def __eq__(self, other): return True\n    def __hash__(self): return 0\n"
            + program("info = oracle.info()\nreturn Same(oracle.decrypt(info['dictionary'][0]))")
        )
        self.assertFalse(play(sneaky).won)
        self.assertEqual(stopped(program(find + "return card.decode()")), ERRORS["shared_answer_type"].replace("{type}", "string"))
        self.assertEqual(stopped(program(find + "return int(card)")), ERRORS["shared_answer_type"].replace("{type}", "number"))
        self.assertIn("without returning anything", stopped(program("oracle.info()")))

    def test_calls_without_their_argument(self) -> None:
        self.assertEqual(stopped(program("return oracle.decrypt()")), ERRORS["decrypt_type"])
        self.assertEqual(stopped(program("return oracle.decrypt('password-0000', 'password-0001')")), ERRORS["decrypt_type"])
        self.assertEqual(stopped(program("return oracle.info(1)")), ERRORS["info_argument"])

    def test_async_program_must_await(self) -> None:
        source = (
            "async def recover(oracle) -> bytes:\n    info = await oracle.info()\n"
            "    i = info['known_candidates'].index(info['known_card'])\n"
            "    return await oracle.decrypt(info['dictionary'][i])\n"
        )
        self.assertTrue(play(source).won)
        lazy = "async def recover(oracle) -> bytes:\n    oracle.info()\n    return b'4000001234567899'\n"
        self.assertIn("Await every oracle call", stopped(lazy))

    def test_time_limit(self) -> None:
        self.assertIn("took longer than 0.5 seconds", stopped(program("import time\ntime.sleep(3)\nreturn b''"), time_limit=0.5))

    def test_page_helpers_are_in_scope(self) -> None:
        source = program("info = oracle.info()\nhits = [equal(c, info['known_card']) for c in info['known_candidates']]\nreturn oracle.decrypt(info['dictionary'][hits.index(True)])")
        self.assertTrue(play(source).won)


class Command(unittest.TestCase):
    def run_game(self, *arguments: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "run_game.py"), *arguments],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=120,
        )

    def test_solution_wins_every_game(self) -> None:
        done = self.run_game("solutions/known_pair.py", "--trials", "20")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("20/20 wins", done.stdout)

    def test_without_a_program_it_plays_the_starter(self) -> None:
        done = self.run_game("--trials", "10")
        self.assertRegex(done.stdout, r"\d+/10 wins")
        self.assertIn("known card:", done.stderr)

    def test_broken_rule_stops_the_batch_and_is_no_loss(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "twice.py"
            path.write_text(program("oracle.info()\noracle.info()\nreturn b''"), encoding="utf-8")
            failed = self.run_game(str(path), "--trials", "5")
        self.assertEqual(failed.returncode, 1)
        self.assertIn(ERRORS["shared_info_limit"], failed.stdout)
        self.assertIn("0 games were completed", failed.stdout)
        self.assertNotIn("success rate", failed.stdout)


if __name__ == "__main__":
    unittest.main()
