import 'crypto-lab-hidden-bit/experiments/style.css';
import {
  mountStudentWorkspace,
  type StudentExercise,
  type StudentWorkspace,
} from 'crypto-lab-hidden-bit/experiments';

import starter from '../python/starters/recover.py?raw';
import solution from '../python/solutions/known_pair.py?raw';
import {
  CARD_BYTES,
  DECRYPT_BUDGET,
  DICTIONARY_SIZE,
  createKnownPlaintextChallenge,
} from './challenge/known-plaintext-recovery.js';
import { withReading } from './reading.js';

export const PYTHON_STARTER = starter;
export const PYTHON_KNOWN_PAIR = solution;

const exercise: StudentExercise<Uint8Array> = {
  id: 'honey-encryption-known-plaintext',
  label: 'Recover the target card from one known pair',
  description:
    'Use a card/ciphertext pair encrypted under the same weak password to identify the real target among plausible honey decryptions.',
  inputHint:
    `Return exactly ${CARD_BYTES} ASCII decimal bytes: b"4000001234567899", not an integer and not grouped display text.`,
  apiHint:
    `def recover(oracle) calls info() once, finds the one known-card match across ${DICTIONARY_SIZE} aligned candidates, then spends the single decrypt(password) call on that dictionary entry.`,
  metric: {
    kind: 'recovery',
    explanation:
      `Recovery success is the fraction of fresh shared-password pairs for which the exact target card also independently decrypts under the password selected by the known pair. Without the side information, a blind password choice from this uniform dictionary succeeds with probability 1/${DICTIONARY_SIZE}.`,
  },
  card: withReading('challenge', {
    construction:
      'Both cards use this lab’s uniform 10^9-account DTE, PBKDF2-HMAC-SHA-256 pad and HEnc/HDec implementation under one fresh weak password.',
    game:
      'The known card and all aligned decryptions of its ciphertext are public side information. Select the only matching password, decrypt the target once and return its exact sixteen card digits.',
    budget:
      `One free info call and exactly ${DECRYPT_BUDGET} target decryption for a published candidate in the ${DICTIONARY_SIZE}-password dictionary. The result must be ${CARD_BYTES} Luhn-valid ASCII decimal bytes.`,
    predict:
      `The known-pair program should recover every eligible trial. A blind dictionary choice should succeed on about 1/${DICTIONARY_SIZE} trials.`,
  }),
  starter: 'async function attack(oracle) { const info = await oracle.info(); return oracle.decrypt(info.dictionary[0]); }',
  python: {
    starter,
    apiHint:
      'def recover(oracle) -> bytes returns sixteen ASCII card digits. info() returns dictionary, known_card and aligned known_candidates; decrypt(password) returns one target-card candidate.',
  },
  worked: {
    source: 'async function attack(oracle) { const info = await oracle.info(); const i = info.known_candidates.findIndex((card) => equal(card, info.known_card)); return oracle.decrypt(info.dictionary[i]); }',
    pythonSource: solution,
    title: 'Bring back the recognition test with one known card',
    prediction: 'Exact target-card recovery on every eligible fresh pair.',
    explanation:
      'Every password still produces a plausible card. The difference is that the attacker already knows what one ciphertext must decrypt to. That equality singles out the shared password; using it once on the target recovers the real card. The checker independently repeats both decryptions and never treats Luhn validity as success.',
  },
  createGame: () => createKnownPlaintextChallenge(),
};

export function mountHoneyEncryptionChallenge(panel: HTMLElement): StudentWorkspace {
  panel.classList.add('student-workspace');
  return mountStudentWorkspace(panel, {
    exercises: [exercise],
    kind: 'Recover',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Recover a fresh target card after one known plaintext restores the password test.',
    intro:
      'Exhibit 6 runs the known-plaintext search for you. Here your own Python program receives the disclosed pair, chooses the one candidate worth spending its target query on, and returns the real card rather than a merely plausible one.',
    rules:
      `Every trial samples a fresh dictionary password, two distinct uniform accounts, two DTE seeds and two salts. Call info() exactly once, use exactly ${DECRYPT_BUDGET} target decryption on a published candidate, and return exactly ${CARD_BYTES} ASCII decimal bytes. The checker requires the hidden target card, independently verifies the selected password against the known pair and independently decrypts the target. Malformed calls, outside candidates, extra calls, wrong return types, exceptions and timeouts fail closed.`,
    runtimeHint:
      'Every trial receives a fresh Python namespace, password, cards, seeds and salts. Python runs in an isolated worker with an external deadline; a timeout terminates it and a later Run starts clean.',
    traceHint:
      'The transcript shows the declared side information and bounded target call. It does not reveal the shared password or target card before scoring.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Compare the disclosed known card with the aligned known-ciphertext candidates.',
        'Use the matching index to select the shared password.',
        'Spend the one target decryption on that password and return its raw card bytes.',
        'Explain why every wrong candidate still passes Luhn but the known equality is decisive.',
      ],
      handIn:
        'Submit your Python program, completed run identifier and success interval, plus one sentence separating plausible-format checks from external plaintext knowledge.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'honey-encryption-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'honey-encryption-known-plaintext.json',
  });
}
