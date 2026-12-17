/// <reference types="node" />

import { describe, expect, it } from 'vitest';

import { interval } from '../he/dte.js';
import { hdec, hencWithSeed } from '../he/he.js';
import { ACCOUNT_SPACE, cardFromAccount } from '../he/luhn.js';
import { syntheticDictionary } from '../he/trials.js';
import {
  CARD_BYTES,
  DECRYPT_BUDGET,
  DICTIONARY_SIZE,
  INFO_BUDGET,
  createKnownPlaintextChallenge,
  evaluateKnownPlaintextRecovery,
} from './known-plaintext-recovery.js';

const contractOwner = 'pins one target decryption, a 32-password dictionary and an exact 16-byte decimal answer';
const recoveryOwner = 'accepts the known-plaintext selection and rejects a blind dictionary choice';
const schemaOwner = 'enforces strict info, dictionary, decrypt and result schemas';
const evidenceOwner = 'requires exact card equality, the known match and an independent target decryption';

const dictionary = syntheticDictionary(DICTIONARY_SIZE);
const trueIndex = 7;
const knownAccount = 123456789;
const targetAccount = 987654321;
const base = BigInt(ACCOUNT_SPACE);
const knownR = Uint8Array.from({ length: 16 }, (_, index) => index);
const targetR = Uint8Array.from({ length: 16 }, (_, index) => index + 16);
const knownSeed = interval(BigInt(knownAccount), base).lo + 0x12345n;
const targetSeed = interval(BigInt(targetAccount), base).lo + 0x67890n;
const knownCiphertext = hencWithSeed(dictionary[trueIndex]!, knownSeed, knownR);
const targetCiphertext = hencWithSeed(dictionary[trueIndex]!, targetSeed, targetR);

const fixtureOptions = {
  dictionary,
  trueIndex,
  knownAccount,
  targetAccount,
  knownCiphertext,
  targetCiphertext,
} as const;

const text = (value: Uint8Array): string => new TextDecoder().decode(value);
const bytes = (value: string): Uint8Array => new TextEncoder().encode(value);

async function solve(game: ReturnType<typeof createKnownPlaintextChallenge>): Promise<Uint8Array> {
  const info = await game.oracles.info(null) as unknown as {
    dictionary: string[];
    known_card: Uint8Array;
    known_candidates: Uint8Array[];
  };
  const match = info.known_candidates.findIndex((candidate) => text(candidate) === text(info.known_card));
  if (match < 0) throw new Error('fixture has no known-plaintext match');
  return game.oracles.decrypt(info.dictionary[match]!) as Promise<Uint8Array>;
}

describe('Honey Encryption known-plaintext recovery Challenge', () => {
  it(contractOwner, () => {
    expect(CARD_BYTES).toBe(16);
    expect(DICTIONARY_SIZE).toBe(32);
    expect(INFO_BUDGET).toBe(1);
    expect(DECRYPT_BUDGET).toBe(1);
  });

  it('uses the authoritative HEnc/HDec path for the cross-language fixture', async () => {
    const game = createKnownPlaintextChallenge(fixtureOptions);
    const answer = await solve(game);
    expect(text(answer)).toBe(cardFromAccount(targetAccount));
    await expect(game.finish(game.parseResult(answer))).resolves.toMatchObject({
      won: true,
      record: {
        exact_card: true,
        known_pair_matched: true,
        target_independently_decrypted: true,
        info_calls: 1,
        info_budget: 1,
        decrypt_calls: 1,
        decrypt_budget: 1,
        dictionary_size: 32,
      },
    });
  });

  it(recoveryOwner, async () => {
    const solved = createKnownPlaintextChallenge(fixtureOptions);
    const answer = await solve(solved);
    await expect(solved.finish(solved.parseResult(answer))).resolves.toMatchObject({ won: true });

    const control = createKnownPlaintextChallenge(fixtureOptions);
    await control.oracles.info(null);
    const blind = await control.oracles.decrypt(dictionary[0]!) as Uint8Array;
    expect(text(blind)).not.toBe(cardFromAccount(targetAccount));
    await expect(control.finish(control.parseResult(blind))).resolves.toMatchObject({ won: false });
  });

  it(schemaOwner, async () => {
    expect(() => createKnownPlaintextChallenge({ ...fixtureOptions, dictionary: dictionary.slice(1) }))
      .toThrow('exactly 32');
    expect(() => createKnownPlaintextChallenge({ ...fixtureOptions, dictionary: [...dictionary.slice(0, -1), dictionary[0]!] }))
      .toThrow('distinct');

    const badInfo = createKnownPlaintextChallenge(fixtureOptions);
    await expect(badInfo.oracles.info('argument')).rejects.toThrow('with no argument');

    const repeatedInfo = createKnownPlaintextChallenge(fixtureOptions);
    await repeatedInfo.oracles.info(null);
    await expect(repeatedInfo.oracles.info(null)).rejects.toThrow('at most 1 calls');

    const malformed = createKnownPlaintextChallenge(fixtureOptions);
    await expect(malformed.oracles.decrypt(bytes('password-0007'))).rejects.toThrow('password string');

    const outside = createKnownPlaintextChallenge(fixtureOptions);
    await expect(outside.oracles.decrypt('not-published')).rejects.toThrow('published dictionary');

    const over = createKnownPlaintextChallenge(fixtureOptions);
    await over.oracles.decrypt(dictionary[trueIndex]!);
    await expect(over.oracles.decrypt(dictionary[trueIndex]!)).rejects.toThrow('Over budget');

    const result = createKnownPlaintextChallenge(fixtureOptions);
    expect(() => result.parseResult(bytes('400000123456789'))).toThrow('exactly 16 bytes');
    expect(() => result.parseResult(bytes('400000123456789x'))).toThrow('ASCII decimal');
    expect(() => result.parseResult(bytes('4000001234567898'))).toThrow('Luhn-valid');
    expect(() => result.parseResult('4000001234567899')).toThrow('byte array');
  });

  it('samples fresh ciphertexts with exactly one disclosed match', async () => {
    const seen = new Set<string>();
    for (let index = 0; index < 24; index += 1) {
      const game = createKnownPlaintextChallenge();
      const info = await game.oracles.info(null) as unknown as {
        dictionary: string[];
        known_card: Uint8Array;
        known_candidates: Uint8Array[];
        target_ciphertext: { R: Uint8Array; C2: Uint8Array };
      };
      const matches = info.known_candidates
        .map((candidate, candidateIndex) => text(candidate) === text(info.known_card) ? candidateIndex : -1)
        .filter((candidateIndex) => candidateIndex >= 0);
      expect(matches).toHaveLength(1);
      const answer = await game.oracles.decrypt(info.dictionary[matches[0]!]!) as Uint8Array;
      await expect(game.finish(game.parseResult(answer))).resolves.toMatchObject({ won: true });
      seen.add(Buffer.from(info.target_ciphertext.R).toString('hex') + Buffer.from(info.target_ciphertext.C2).toString('hex'));
    }
    expect(seen.size).toBe(24);
  });

  it(evidenceOwner, () => {
    const expected = bytes(cardFromAccount(targetAccount));
    const trueLog = [
      { method: 'info' } as never,
      { method: 'decrypt', input: dictionary[trueIndex] } as never,
    ];
    expect(evaluateKnownPlaintextRecovery(
      expected,
      expected,
      knownAccount,
      knownCiphertext,
      targetCiphertext,
      trueLog,
    )).toMatchObject({
      exactCard: true,
      knownPairMatches: true,
      targetDecryptsToAnswer: true,
      won: true,
    });

    const wrongPassword = dictionary[0]!;
    const wrongTarget = cardFromAccount(Number(hdec(wrongPassword, targetCiphertext, base)));
    const wrongLog = [
      { method: 'info' } as never,
      { method: 'decrypt', input: wrongPassword } as never,
    ];
    const exactWithWrongPassword = evaluateKnownPlaintextRecovery(
      expected, expected, knownAccount, knownCiphertext, targetCiphertext, wrongLog,
    );
    expect(exactWithWrongPassword).toMatchObject({
      exactCard: true,
      knownPairMatches: false,
      targetDecryptsToAnswer: false,
      won: false,
    });

    expect(evaluateKnownPlaintextRecovery(
      bytes(wrongTarget), expected, knownAccount, knownCiphertext, targetCiphertext, wrongLog,
    )).toMatchObject({
      exactCard: false,
      knownPairMatches: false,
      targetDecryptsToAnswer: true,
      won: false,
    });

    expect(evaluateKnownPlaintextRecovery(
      bytes(wrongTarget), expected, knownAccount, knownCiphertext, targetCiphertext, trueLog,
    )).toMatchObject({
      exactCard: false,
      knownPairMatches: true,
      targetDecryptsToAnswer: false,
      won: false,
    });

    expect(evaluateKnownPlaintextRecovery(
      expected,
      bytes(cardFromAccount(0)),
      knownAccount,
      knownCiphertext,
      targetCiphertext,
      trueLog,
    )).toMatchObject({
      exactCard: false,
      knownPairMatches: true,
      targetDecryptsToAnswer: true,
      won: false,
    });

    expect(evaluateKnownPlaintextRecovery(
      expected,
      expected,
      knownAccount + 1,
      knownCiphertext,
      targetCiphertext,
      trueLog,
    )).toMatchObject({
      exactCard: true,
      knownPairMatches: false,
      targetDecryptsToAnswer: true,
      won: false,
    });

    expect(evaluateKnownPlaintextRecovery(
      expected,
      expected,
      knownAccount,
      knownCiphertext,
      knownCiphertext,
      trueLog,
    )).toMatchObject({
      exactCard: true,
      knownPairMatches: true,
      targetDecryptsToAnswer: false,
      won: false,
    });

    const noCalls = evaluateKnownPlaintextRecovery(
      expected, expected, knownAccount, knownCiphertext, targetCiphertext, [],
    );
    expect(noCalls).toMatchObject({ infoCalls: 0, decryptCalls: 0, won: false });

    expect(evaluateKnownPlaintextRecovery(
      expected,
      expected,
      knownAccount,
      knownCiphertext,
      targetCiphertext,
      [{ method: 'decrypt', input: dictionary[trueIndex] } as never],
    )).toMatchObject({ infoCalls: 0, decryptCalls: 1, won: false });

    expect(evaluateKnownPlaintextRecovery(
      expected,
      expected,
      knownAccount,
      knownCiphertext,
      targetCiphertext,
      [
        { method: 'info' } as never,
        { method: 'decrypt', input: dictionary[trueIndex] } as never,
        { method: 'decrypt', input: dictionary[trueIndex] } as never,
      ],
    )).toMatchObject({
      exactCard: true,
      knownPairMatches: true,
      targetDecryptsToAnswer: true,
      decryptCalls: 2,
      won: false,
    });
  });
});
