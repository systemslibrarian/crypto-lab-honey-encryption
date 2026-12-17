from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import (  # noqa: E402
    CARD_BYTES, DECRYPT_BUDGET, DICTIONARY_SIZE, INFO_BUDGET,
    Oracle, _decode, _pad, card_from_account, luhn_valid,
)


def _load_solution():
    path = ROOT / "solutions" / "known_pair.py"
    spec = importlib.util.spec_from_file_location("honey_solution", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class HoneyEncryptionKitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fixture = json.loads((ROOT / "fixtures" / "known-pair.json").read_text())
        cls.solution = _load_solution()

    def test_contract_constants(self) -> None:
        self.assertEqual(
            (CARD_BYTES, DICTIONARY_SIZE, INFO_BUDGET, DECRYPT_BUDGET),
            (16, 32, 1, 1),
        )

    def test_fixture_reproduces_the_browser_relation(self) -> None:
        fixture = self.fixture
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

    def test_known_solution_recovers_fixture_and_fresh_games(self) -> None:
        for oracle in [Oracle.from_fixture(self.fixture), Oracle(), Oracle()]:
            result = oracle.judge(self.solution.recover(oracle))
            self.assertTrue(result.won)
            self.assertTrue(result.exact_card)
            self.assertTrue(result.known_pair_matched)
            self.assertTrue(result.target_independently_decrypted)

    def test_wrong_types_candidates_calls_and_results_fail_closed(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        with self.assertRaisesRegex(TypeError, "password string"):
            oracle.decrypt(b"password-0007")  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "published dictionary"):
            Oracle.from_fixture(self.fixture).decrypt("outside")

        repeated = Oracle.from_fixture(self.fixture)
        repeated.decrypt(repeated.dictionary[0])
        with self.assertRaisesRegex(RuntimeError, "at most one"):
            repeated.decrypt(repeated.dictionary[0])

        with self.assertRaisesRegex(TypeError, "return bytes"):
            Oracle.from_fixture(self.fixture).judge("4000001234567899")  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "sixteen ASCII"):
            Oracle.from_fixture(self.fixture).judge(b"400000123456789")
        self.assertTrue(luhn_valid(card_from_account(0)))

    def test_blind_control_is_rejected(self) -> None:
        oracle = Oracle.from_fixture(self.fixture)
        info = oracle.info()
        answer = oracle.decrypt(info["dictionary"][0])
        result = oracle.judge(answer)
        self.assertFalse(result.won)
        self.assertFalse(result.exact_card)
        self.assertFalse(result.known_pair_matched)
        self.assertTrue(result.target_independently_decrypted)


if __name__ == "__main__":
    unittest.main()
