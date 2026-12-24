import {
  createBudgetedGame,
  readBytes,
  type KitJudgement,
  type KitLogEntry,
  type StudentGame,
  type WireValue,
} from 'crypto-lab-hidden-bit/experiments';

import WORDS from '../../python/fixtures/messages.json';
import { decode, randomBelow } from '../he/dte.js';
import {
  R_BYTES,
  hdec,
  hdecSeed,
  henc,
  type HeCiphertext,
} from '../he/he.js';
import { ACCOUNT_SPACE, cardFromAccount, luhnValid } from '../he/luhn.js';
import { syntheticDictionary } from '../he/trials.js';

export const CARD_BYTES = 16;
export const DICTIONARY_SIZE = 32;
export const INFO_BUDGET = 1;
export const DECRYPT_BUDGET = 1;

const ACCOUNT_BASE = BigInt(ACCOUNT_SPACE);
const encoder = new TextEncoder();

export interface KnownPlaintextInfo {
  readonly dictionary: readonly string[];
  readonly known_card: Uint8Array;
  readonly known_candidates: readonly Uint8Array[];
  readonly known_ciphertext: { readonly R: Uint8Array; readonly C2: Uint8Array };
  readonly target_ciphertext: { readonly R: Uint8Array; readonly C2: Uint8Array };
  readonly card_bytes: number;
  readonly dictionary_size: number;
  readonly decrypt_budget: number;
  readonly side_information: string;
}

export interface KnownPlaintextOptions {
  readonly dictionary?: readonly string[];
  readonly trueIndex?: number;
  readonly knownAccount?: number;
  readonly targetAccount?: number;
  readonly knownCiphertext?: HeCiphertext;
  readonly targetCiphertext?: HeCiphertext;
}

export interface KnownPlaintextEvaluation {
  readonly exactCard: boolean;
  readonly knownPairMatches: boolean;
  readonly targetDecryptsToAnswer: boolean;
  readonly infoCalls: number;
  readonly decryptCalls: number;
  readonly selectedPassword: string | null;
  readonly won: boolean;
}

function noArgument(argument: unknown): boolean {
  return argument === null
    || argument === undefined
    || (Array.isArray(argument) && argument.length === 0);
}

function copyCiphertext(ciphertext: HeCiphertext, where: string): HeCiphertext {
  if (!(ciphertext.R instanceof Uint8Array) || ciphertext.R.length !== R_BYTES) {
    throw new TypeError(`${where} R must be exactly ${R_BYTES} bytes.`);
  }
  if (ciphertext.C2 < 0n || ciphertext.C2 >= (1n << 64n)) {
    throw new TypeError(`${where} C2 must be an unsigned 64-bit integer.`);
  }
  return { R: ciphertext.R.slice(), C2: ciphertext.C2 };
}

function u64Bytes(value: bigint): Uint8Array {
  const output = new Uint8Array(8);
  let remaining = value;
  for (let index = output.length - 1; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return output;
}

function wireCiphertext(ciphertext: HeCiphertext): { R: Uint8Array; C2: Uint8Array } {
  return { R: ciphertext.R.slice(), C2: u64Bytes(ciphertext.C2) };
}

function cardBytes(account: number): Uint8Array {
  return encoder.encode(cardFromAccount(account));
}

function parseCard(value: unknown, where: string): Uint8Array {
  const bytes = readBytes(value, where, { exact: CARD_BYTES });
  const card = String.fromCharCode(...bytes);
  if (!/^\d{16}$/.test(card)) {
    throw new TypeError(WORDS.errors.answer_digits);
  }
  if (!luhnValid(card)) {
    throw new TypeError(WORDS.errors.answer_luhn);
  }
  return bytes;
}

function validateAccount(value: number, where: string): number {
  if (!Number.isInteger(value) || value < 0 || value >= ACCOUNT_SPACE) {
    throw new TypeError(`${where} must be an integer in [0, ${ACCOUNT_SPACE}).`);
  }
  return value;
}

function validateDictionary(value: readonly string[]): string[] {
  if (value.length !== DICTIONARY_SIZE) {
    throw new TypeError(`Dictionary must contain exactly ${DICTIONARY_SIZE} candidates.`);
  }
  if (value.some((password) => typeof password !== 'string' || password.length === 0)) {
    throw new TypeError('Every dictionary candidate must be a non-empty string.');
  }
  if (new Set(value).size !== value.length) {
    throw new TypeError('Dictionary candidates must be distinct.');
  }
  return [...value];
}

function independentlyDecrypt(password: string, ciphertext: HeCiphertext): number {
  // The checker decrypts again itself instead of trusting the card that the
  // oracle method returned.
  return Number(decode(hdecSeed(password, ciphertext), ACCOUNT_BASE));
}

function selectedPassword(log: readonly KitLogEntry[]): string | null {
  const calls = log.filter((entry) => entry.method === 'decrypt');
  return calls.length >= 1 && typeof calls[0]!.input === 'string'
    ? calls[0]!.input
    : null;
}

export function evaluateKnownPlaintextRecovery(
  answer: Uint8Array,
  expectedTargetCard: Uint8Array,
  knownAccount: number,
  knownCiphertext: HeCiphertext,
  targetCiphertext: HeCiphertext,
  log: readonly KitLogEntry[],
): KnownPlaintextEvaluation {
  const chosen = selectedPassword(log);
  const answerText = String.fromCharCode(...answer);
  const expectedText = String.fromCharCode(...expectedTargetCard);
  const exactCard = answerText === expectedText;
  const knownPairMatches = chosen !== null
    && independentlyDecrypt(chosen, knownCiphertext) === knownAccount;
  const targetDecryptsToAnswer = chosen !== null
    && cardFromAccount(independentlyDecrypt(chosen, targetCiphertext)) === answerText;
  const infoCalls = log.filter((entry) => entry.method === 'info').length;
  const decryptCalls = log.filter((entry) => entry.method === 'decrypt').length;
  return {
    exactCard,
    knownPairMatches,
    targetDecryptsToAnswer,
    infoCalls,
    decryptCalls,
    selectedPassword: chosen,
    won: exactCard
      && knownPairMatches
      && targetDecryptsToAnswer
      && infoCalls === INFO_BUDGET
      && decryptCalls === DECRYPT_BUDGET,
  };
}

/** The sentence shown with a result: the first condition that failed, or what was found. */
export function explainResult(result: KnownPlaintextEvaluation, answer: Uint8Array): string {
  const { details } = WORDS;
  if (result.won) return details.won.replace('{card}', String.fromCharCode(...answer));
  if (result.decryptCalls !== DECRYPT_BUDGET) return details.no_decrypt;
  if (result.infoCalls !== INFO_BUDGET) return details.no_info;
  return result.knownPairMatches ? details.wrong_card : details.wrong_password;
}

function prepareTrial(options: KnownPlaintextOptions): {
  dictionary: string[];
  truePassword: string;
  knownAccount: number;
  targetAccount: number;
  knownCiphertext: HeCiphertext;
  targetCiphertext: HeCiphertext;
  knownCandidates: Uint8Array[];
} {
  const dictionary = validateDictionary(options.dictionary ?? syntheticDictionary(DICTIONARY_SIZE));
  const explicit = options.trueIndex !== undefined
    || options.knownAccount !== undefined
    || options.targetAccount !== undefined
    || options.knownCiphertext !== undefined
    || options.targetCiphertext !== undefined;

  for (let attempt = 0; attempt < 128; attempt += 1) {
    const trueIndex = options.trueIndex ?? Number(randomBelow(BigInt(dictionary.length)));
    if (!Number.isInteger(trueIndex) || trueIndex < 0 || trueIndex >= dictionary.length) {
      throw new TypeError(`True dictionary index must be in [0, ${dictionary.length}).`);
    }
    const truePassword = dictionary[trueIndex]!;
    const knownAccount = validateAccount(
      options.knownAccount ?? Number(randomBelow(ACCOUNT_BASE)),
      'Known account',
    );
    let targetAccount = validateAccount(
      options.targetAccount ?? Number(randomBelow(ACCOUNT_BASE)),
      'Target account',
    );
    if (!explicit && targetAccount === knownAccount) {
      targetAccount = (targetAccount + 1) % ACCOUNT_SPACE;
    }
    const knownCiphertext = options.knownCiphertext === undefined
      ? henc(truePassword, BigInt(knownAccount), ACCOUNT_BASE)
      : copyCiphertext(options.knownCiphertext, 'Known ciphertext');
    const targetCiphertext = options.targetCiphertext === undefined
      ? henc(truePassword, BigInt(targetAccount), ACCOUNT_BASE)
      : copyCiphertext(options.targetCiphertext, 'Target ciphertext');

    if (hdec(truePassword, knownCiphertext, ACCOUNT_BASE) !== BigInt(knownAccount)) {
      throw new Error('The supplied known ciphertext does not decrypt to the declared known account.');
    }
    if (hdec(truePassword, targetCiphertext, ACCOUNT_BASE) !== BigInt(targetAccount)) {
      throw new Error('The supplied target ciphertext does not decrypt to the declared target account.');
    }

    const knownCandidates = dictionary.map((password) =>
      cardBytes(Number(hdec(password, knownCiphertext, ACCOUNT_BASE))));
    const knownCardText = cardFromAccount(knownAccount);
    const matches = knownCandidates.filter(
      (candidate) => String.fromCharCode(...candidate) === knownCardText,
    ).length;
    if (matches === 1) {
      return {
        dictionary,
        truePassword,
        knownAccount,
        targetAccount,
        knownCiphertext,
        targetCiphertext,
        knownCandidates,
      };
    }
    if (explicit) {
      throw new Error('The supplied trial does not have exactly one known-plaintext match.');
    }
  }
  throw new Error('Could not sample a unique known-plaintext match after 128 attempts.');
}

export function createKnownPlaintextChallenge(
  options: KnownPlaintextOptions = {},
): StudentGame<Uint8Array> {
  const trial = prepareTrial(options);
  const expectedTargetCard = cardBytes(trial.targetAccount);
  const info: KnownPlaintextInfo = {
    dictionary: [...trial.dictionary],
    known_card: cardBytes(trial.knownAccount),
    known_candidates: trial.knownCandidates.map((candidate) => candidate.slice()),
    known_ciphertext: wireCiphertext(trial.knownCiphertext),
    target_ciphertext: wireCiphertext(trial.targetCiphertext),
    card_bytes: CARD_BYTES,
    dictionary_size: DICTIONARY_SIZE,
    decrypt_budget: DECRYPT_BUDGET,
    side_information: WORDS.side_information,
  };

  return createBudgetedGame<Uint8Array>({
    budget: DECRYPT_BUDGET,
    publicLimit: INFO_BUDGET,
    methods: {
      info: {
        counted: false,
        run(argument: unknown): WireValue {
          if (!noArgument(argument)) throw new TypeError(WORDS.errors.info_argument);
          return info as unknown as WireValue;
        },
      },
      decrypt: {
        counted: true,
        run(argument: unknown): WireValue {
          if (typeof argument !== 'string') {
            throw new TypeError(WORDS.errors.decrypt_type);
          }
          if (!trial.dictionary.includes(argument)) {
            throw new Error(WORDS.errors.decrypt_outside);
          }
          return cardBytes(Number(hdec(argument, trial.targetCiphertext, ACCOUNT_BASE)));
        },
      },
    },
    parseResult(raw: unknown): Uint8Array {
      return parseCard(raw, 'recover(oracle) result');
    },
    judge(answer: Uint8Array, log: readonly KitLogEntry[]): KitJudgement {
      const result = evaluateKnownPlaintextRecovery(
        answer,
        expectedTargetCard,
        trial.knownAccount,
        trial.knownCiphertext,
        trial.targetCiphertext,
        log,
      );
      return {
        won: result.won,
        title: result.won ? WORDS.titles.won : WORDS.titles.lost,
        detail: explainResult(result, answer),
        record: {
          exact_card: result.exactCard,
          known_pair_matched: result.knownPairMatches,
          target_independently_decrypted: result.targetDecryptsToAnswer,
          info_calls: result.infoCalls,
          info_budget: INFO_BUDGET,
          decrypt_calls: result.decryptCalls,
          decrypt_budget: DECRYPT_BUDGET,
          dictionary_size: DICTIONARY_SIZE,
        },
      };
    },
  });
}
