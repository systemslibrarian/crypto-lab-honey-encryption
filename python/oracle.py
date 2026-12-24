"""The known-pair game of the Honey Encryption Challenge, for your own computer.

It is the same honey encryption as on the page (src/he), written with Python's
standard library only: the same encoder, the same PBKDF2-HMAC-SHA-256 pad and the
same card numbers. The rules, the order of the checks and the words are the page's;
the words are in fixtures/messages.json, which the page reads too.

This file is for this classroom game only.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import pbkdf2_hmac
from pathlib import Path
from secrets import randbelow, token_bytes
from typing import Any

CARD_BYTES = 16
DICTIONARY_SIZE = 32
INFO_BUDGET = 1
DECRYPT_BUDGET = 1
ACCOUNT_SPACE = 10**9
SEED_SPACE = 1 << 64
PBKDF2_ITERATIONS = 100
R_BYTES = 16

WORDS = json.loads((Path(__file__).resolve().parent / "fixtures" / "messages.json").read_text(encoding="utf-8"))
ERRORS = WORDS["errors"]
DETAILS = WORDS["details"]


def synthetic_dictionary() -> list[str]:
    return [f"password-{index:04d}" for index in range(DICTIONARY_SIZE)]


def _boundary(index: int) -> int:
    return (index * SEED_SPACE + ACCOUNT_SPACE - 1) // ACCOUNT_SPACE


def _encode(account: int) -> int:
    low = _boundary(account)
    high = _boundary(account + 1)
    return low + randbelow(high - low)


def _decode(seed: int) -> int:
    if not 0 <= seed < SEED_SPACE:
        raise ValueError("seed must be an unsigned 64-bit integer")
    return seed * ACCOUNT_SPACE // SEED_SPACE


def _pad(password: str, salt: bytes) -> int:
    raw = pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=8,
    )
    return int.from_bytes(raw, "big")


def _encrypt(password: str, account: int) -> tuple[bytes, int]:
    salt = token_bytes(R_BYTES)
    return salt, _pad(password, salt) ^ _encode(account)


def _decrypt(password: str, ciphertext: tuple[bytes, int]) -> int:
    salt, masked_seed = ciphertext
    if len(salt) != R_BYTES or not 0 <= masked_seed < SEED_SPACE:
        raise ValueError("malformed honey ciphertext")
    return _decode(masked_seed ^ _pad(password, salt))


def _check_digit(body: str) -> int:
    if not body.isascii() or not body.isdigit():
        raise ValueError("card body must be ASCII decimal")
    length = len(body) + 1
    total = 0
    for index, character in enumerate(body):
        value = int(character)
        if index % 2 == length % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return (10 - total % 10) % 10


def card_from_account(account: int) -> bytes:
    if not 0 <= account < ACCOUNT_SPACE:
        raise ValueError("account outside the declared message space")
    body = "400000" + f"{account:09d}"
    return (body + str(_check_digit(body))).encode("ascii")


def luhn_valid(card: bytes) -> bool:
    if len(card) != CARD_BYTES or not card.isascii() or not card.isdigit():
        return False
    total = 0
    for index, character in enumerate(card.decode("ascii")):
        value = int(character)
        if index % 2 == len(card) % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


class GameError(Exception):
    """A broken rule. The game ends as an error: never a win, never a loss."""


@dataclass
class Outcome:
    won: bool
    title: str
    detail: str
    record: dict[str, Any] = field(default_factory=dict)


def _type_name(value: Any) -> str:
    """The word that the page's message uses for a value of this type."""
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return "object"


def read_card(value: Any) -> bytes:
    """Check the program's answer as the page does: type, length, digits, check digit."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        card = bytes(memoryview(value))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            # The page gets JavaScript numbers, so 52.0 is the whole number 52 there.
            if type(item) not in (int, float) or item != item // 1 or not 0 <= item <= 255:
                raise GameError(ERRORS["shared_answer_byte"].replace("{index}", str(index)))
        card = bytes(int(item) for item in value)
    else:
        raise GameError(ERRORS["shared_answer_type"].replace("{type}", _type_name(value)))
    if len(card) != CARD_BYTES:
        raise GameError(ERRORS["shared_answer_length"].replace("{count}", str(len(card))))
    if not card.isascii() or not card.isdigit():
        raise GameError(ERRORS["answer_digits"])
    if not luhn_valid(card):
        raise GameError(ERRORS["answer_luhn"])
    return card


class Game:
    """One fresh game. Every secret is drawn with the `secrets` module.

    Your program never sees this object: run_game.py keeps it in its own process
    and passes on only the two calls, info and decrypt.
    """

    def __init__(self) -> None:
        dictionary = synthetic_dictionary()
        for _ in range(128):
            index = randbelow(DICTIONARY_SIZE)
            known_account = randbelow(ACCOUNT_SPACE)
            target_account = randbelow(ACCOUNT_SPACE)
            if target_account == known_account:
                target_account = (target_account + 1) % ACCOUNT_SPACE
            known = _encrypt(dictionary[index], known_account)
            target = _encrypt(dictionary[index], target_account)
            candidates = [card_from_account(_decrypt(password, known)) for password in dictionary]
            if candidates.count(card_from_account(known_account)) == 1:
                break
        else:
            raise RuntimeError("could not sample a unique known-plaintext match")
        self._start(dictionary, index, known_account, target_account, known, target)

    @classmethod
    def from_fixture(cls, fixture: dict[str, Any]) -> "Game":
        """The fixed game in fixtures/known-pair.json, for tests."""
        dictionary = list(fixture["dictionary"])
        if len(dictionary) != DICTIONARY_SIZE or len(set(dictionary)) != DICTIONARY_SIZE:
            raise ValueError("fixture dictionary must contain 32 distinct candidates")
        index = int(fixture["true_index"])
        known_account = int(fixture["known_account"])
        target_account = int(fixture["target_account"])
        known = (bytes.fromhex(fixture["known_R_hex"]), int(fixture["known_C2_hex"], 16))
        target = (bytes.fromhex(fixture["target_R_hex"]), int(fixture["target_C2_hex"], 16))
        if _decrypt(dictionary[index], known) != known_account:
            raise ValueError("fixture known ciphertext does not match")
        if _decrypt(dictionary[index], target) != target_account:
            raise ValueError("fixture target ciphertext does not match")
        game = cls.__new__(cls)
        game._start(dictionary, index, known_account, target_account, known, target)
        if game._known_candidates.count(card_from_account(known_account)) != 1:
            raise ValueError("fixture known match is not unique")
        return game

    def _start(
        self, dictionary: list[str], index: int, known_account: int, target_account: int,
        known: tuple[bytes, int], target: tuple[bytes, int],
    ) -> None:
        self._dictionary = dictionary
        self._true_password = dictionary[index]
        self._known_account = known_account
        self._target_account = target_account
        self._known = known
        self._target = target
        self._known_candidates = [card_from_account(_decrypt(password, known)) for password in dictionary]
        self._info_calls = 0
        self._decrypt_calls = 0
        self._selected: str | None = None
        self._closed = False
        self._failed = False

    def _check_open(self) -> None:
        if self._closed or self._failed:
            raise GameError(ERRORS["shared_ended"])

    def info(self, argument: Any = None) -> dict[str, Any]:
        """Everything public in this game, as a dict. Once per game."""
        self._check_open()
        try:
            self._info_calls += 1
            if self._info_calls > INFO_BUDGET:
                raise GameError(ERRORS["shared_info_limit"])
            # info() arrives as [] and info(None) as None, as on the page.
            if argument is not None and not (type(argument) in (list, tuple) and len(argument) == 0):
                raise GameError(ERRORS["info_argument"])
        except GameError:
            self._failed = True
            raise
        return {
            "dictionary": list(self._dictionary),
            "known_card": card_from_account(self._known_account),
            "known_candidates": list(self._known_candidates),
            "known_ciphertext": {"R": self._known[0], "C2": self._known[1].to_bytes(8, "big")},
            "target_ciphertext": {"R": self._target[0], "C2": self._target[1].to_bytes(8, "big")},
            "card_bytes": CARD_BYTES,
            "dictionary_size": DICTIONARY_SIZE,
            "decrypt_budget": DECRYPT_BUDGET,
            "side_information": WORDS["side_information"],
        }

    def decrypt(self, argument: Any = None) -> bytes:
        """The card that one dictionary password gives for the target ciphertext. Once per game."""
        self._check_open()
        try:
            self._decrypt_calls += 1
            if self._decrypt_calls > DECRYPT_BUDGET:
                raise GameError(ERRORS["shared_over_budget"].replace("{count}", str(self._decrypt_calls)))
            if not isinstance(argument, str):
                raise GameError(ERRORS["decrypt_type"])
            if argument not in self._dictionary:
                raise GameError(ERRORS["decrypt_outside"])
        except GameError:
            self._failed = True
            raise
        self._selected = argument
        return card_from_account(_decrypt(argument, self._target))

    def finish(self, answer: Any) -> Outcome:
        """Judge the program's answer. A malformed answer ends the game as an error."""
        self._check_open()
        try:
            card = read_card(answer)
        except GameError:
            self._failed = True
            raise
        self._closed = True
        chosen = self._selected
        exact = card == card_from_account(self._target_account)
        known_match = chosen is not None and _decrypt(chosen, self._known) == self._known_account
        target_match = chosen is not None and card_from_account(_decrypt(chosen, self._target)) == card
        won = (
            exact
            and known_match
            and target_match
            and self._info_calls == INFO_BUDGET
            and self._decrypt_calls == DECRYPT_BUDGET
        )
        if won:
            detail = DETAILS["won"].replace("{card}", card.decode("ascii"))
        elif self._decrypt_calls != DECRYPT_BUDGET:
            detail = DETAILS["no_decrypt"]
        elif self._info_calls != INFO_BUDGET:
            detail = DETAILS["no_info"]
        elif not known_match:
            detail = DETAILS["wrong_password"]
        else:
            detail = DETAILS["wrong_card"]
        return Outcome(
            won=won,
            title=WORDS["titles"]["won" if won else "lost"],
            detail=detail,
            record={
                "exact_card": exact,
                "known_pair_matched": known_match,
                "target_independently_decrypted": target_match,
                "info_calls": self._info_calls,
                "info_budget": INFO_BUDGET,
                "decrypt_calls": self._decrypt_calls,
                "decrypt_budget": DECRYPT_BUDGET,
                "dictionary_size": DICTIONARY_SIZE,
            },
        )
