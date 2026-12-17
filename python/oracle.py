"""Dependency-free home-practice model of the Honey Encryption Challenge."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import pbkdf2_hmac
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


@dataclass(frozen=True)
class Judgement:
    won: bool
    exact_card: bool
    known_pair_matched: bool
    target_independently_decrypted: bool
    info_calls: int
    decrypt_calls: int


class Oracle:
    def __init__(self) -> None:
        self.dictionary = synthetic_dictionary()
        self.info_calls = 0
        self.decrypt_calls = 0
        self.selected_password: str | None = None

        for _ in range(128):
            self.true_index = randbelow(DICTIONARY_SIZE)
            self.true_password = self.dictionary[self.true_index]
            self.known_account = randbelow(ACCOUNT_SPACE)
            self.target_account = randbelow(ACCOUNT_SPACE)
            if self.target_account == self.known_account:
                self.target_account = (self.target_account + 1) % ACCOUNT_SPACE
            self.known_ciphertext = _encrypt(self.true_password, self.known_account)
            self.target_ciphertext = _encrypt(self.true_password, self.target_account)
            self.known_candidates = [
                card_from_account(_decrypt(password, self.known_ciphertext))
                for password in self.dictionary
            ]
            if self.known_candidates.count(card_from_account(self.known_account)) == 1:
                break
        else:
            raise RuntimeError("could not sample a unique known-plaintext match")

    @classmethod
    def from_fixture(cls, fixture: dict[str, Any]) -> "Oracle":
        oracle = cls.__new__(cls)
        oracle.dictionary = list(fixture["dictionary"])
        if len(oracle.dictionary) != DICTIONARY_SIZE or len(set(oracle.dictionary)) != DICTIONARY_SIZE:
            raise ValueError("fixture dictionary must contain 32 distinct candidates")
        oracle.true_index = int(fixture["true_index"])
        oracle.true_password = oracle.dictionary[oracle.true_index]
        oracle.known_account = int(fixture["known_account"])
        oracle.target_account = int(fixture["target_account"])
        oracle.known_ciphertext = (
            bytes.fromhex(fixture["known_R_hex"]), int(fixture["known_C2_hex"], 16),
        )
        oracle.target_ciphertext = (
            bytes.fromhex(fixture["target_R_hex"]), int(fixture["target_C2_hex"], 16),
        )
        oracle.known_candidates = [
            card_from_account(_decrypt(password, oracle.known_ciphertext))
            for password in oracle.dictionary
        ]
        if _decrypt(oracle.true_password, oracle.known_ciphertext) != oracle.known_account:
            raise ValueError("fixture known ciphertext does not match")
        if _decrypt(oracle.true_password, oracle.target_ciphertext) != oracle.target_account:
            raise ValueError("fixture target ciphertext does not match")
        if oracle.known_candidates.count(card_from_account(oracle.known_account)) != 1:
            raise ValueError("fixture known match is not unique")
        oracle.info_calls = 0
        oracle.decrypt_calls = 0
        oracle.selected_password = None
        return oracle

    def info(self) -> dict[str, Any]:
        self.info_calls += 1
        if self.info_calls > INFO_BUDGET:
            raise RuntimeError("oracle.info() may be called at most once")
        return {
            "dictionary": list(self.dictionary),
            "known_card": card_from_account(self.known_account),
            "known_candidates": list(self.known_candidates),
            "known_ciphertext": {
                "R": self.known_ciphertext[0],
                "C2": self.known_ciphertext[1].to_bytes(8, "big"),
            },
            "target_ciphertext": {
                "R": self.target_ciphertext[0],
                "C2": self.target_ciphertext[1].to_bytes(8, "big"),
            },
            "card_bytes": CARD_BYTES,
            "dictionary_size": DICTIONARY_SIZE,
            "decrypt_budget": DECRYPT_BUDGET,
            "side_information": (
                "The known card and aligned candidate table use the same password as the target."
            ),
        }

    def decrypt(self, password: str) -> bytes:
        self.decrypt_calls += 1
        if self.decrypt_calls > DECRYPT_BUDGET:
            raise RuntimeError("oracle.decrypt() permits at most one target decryption")
        if not isinstance(password, str):
            raise TypeError("oracle.decrypt(password) needs one password string")
        if password not in self.dictionary:
            raise ValueError("password must be a published dictionary candidate")
        self.selected_password = password
        return card_from_account(_decrypt(password, self.target_ciphertext))

    def judge(self, answer: bytes) -> Judgement:
        if not isinstance(answer, bytes):
            raise TypeError("recover(oracle) must return bytes")
        if len(answer) != CARD_BYTES or not answer.isascii() or not answer.isdigit():
            raise ValueError("recover(oracle) must return exactly sixteen ASCII decimal bytes")
        if not luhn_valid(answer):
            raise ValueError("recover(oracle) must return a Luhn-valid card")
        expected = card_from_account(self.target_account)
        exact = answer == expected
        known_match = self.selected_password is not None and (
            _decrypt(self.selected_password, self.known_ciphertext) == self.known_account
        )
        target_match = self.selected_password is not None and (
            card_from_account(_decrypt(self.selected_password, self.target_ciphertext)) == answer
        )
        won = (
            exact
            and known_match
            and target_match
            and self.info_calls == INFO_BUDGET
            and self.decrypt_calls == DECRYPT_BUDGET
        )
        return Judgement(
            won=won,
            exact_card=exact,
            known_pair_matched=known_match,
            target_independently_decrypted=target_match,
            info_calls=self.info_calls,
            decrypt_calls=self.decrypt_calls,
        )
