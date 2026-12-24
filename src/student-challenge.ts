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
  INFO_BUDGET,
  createKnownPlaintextChallenge,
} from './challenge/known-plaintext-recovery.js';
import { withReading } from './reading.js';

export const PYTHON_STARTER = starter;
export const PYTHON_KNOWN_PAIR = solution;

export const exercise: StudentExercise<Uint8Array> = {
  id: 'honey-encryption-known-plaintext',
  label: 'Recover the target card from one known pair',
  description:
    `Two cards were encrypted with the same password, one of ${DICTIONARY_SIZE}. You know the first card. Find the second one, the target card.`,
  inputHint:
    `Return the target card as ${CARD_BYTES} digits in bytes, for example b"4000001234567899": no spaces, and not a str or an int.`,
  apiHint:
    'attack(oracle) calls oracle.info() once and oracle.decrypt(password) once, and returns the sixteen card digits.',
  metric: {
    kind: 'recovery',
    explanation:
      `Success rate: the share of games in which your program used the shared password and returned the real target card. Every game has a new password, new cards and new random values. A program that picks a password without looking at the known pair wins with probability 1/${DICTIONARY_SIZE}.`,
  },
  card: withReading('challenge', {
    construction:
      'Each card is encrypted with this lab’s own honey encryption, as in Exhibit 3: the nine account digits become a random 64-bit seed, and the seed is XORed with a pad made from the password and a random salt (PBKDF2-HMAC-SHA-256, 100 iterations). Both cards use the same password.',
    game:
      `Each of the ${DICTIONARY_SIZE} passwords turns both ciphertexts into a card with a correct check digit, so a card that looks right proves nothing. You also know the real card in the first ciphertext. Return the real card in the second one.`,
    budget:
      `${DECRYPT_BUDGET} call to oracle.decrypt, with a password from the dictionary, and ${INFO_BUDGET} free call to oracle.info. A second call to either one ends the game as an error.`,
    predict:
      'How often does a program win if it picks a password without looking at the known pair? And how likely is it that a wrong password gives exactly the known card, when there are 1,000,000,000 possible cards?',
  }),
  starter: 'async function attack(oracle) { const info = await oracle.info(); return oracle.decrypt(info.dictionary[0]); }',
  python: {
    starter,
    apiHint:
      `oracle.info() returns a dict: dictionary (the ${DICTIONARY_SIZE} passwords), known_card, known_candidates (known_candidates[i] is the card that dictionary[i] gives for the known ciphertext), known_ciphertext and target_ciphertext. oracle.decrypt(password) returns the card that this password gives for the target ciphertext. Call each one once.`,
  },
  worked: {
    source: 'async function attack(oracle) { const info = await oracle.info(); const i = info.known_candidates.findIndex((card) => equal(card, info.known_card)); return oracle.decrypt(info.dictionary[i]); }',
    pythonSource: solution,
    title: 'Use the known card to test each password',
    prediction: 'Wins every game.',
    explanation:
      'Every password gives a card with a correct check digit, so the target ciphertext alone does not show which password is right. The known pair does: the shared password turns the known ciphertext into the known card, and a wrong password gives that exact card with probability of only about 1 in 1,000,000,000. (If that ever happens, the game draws again, so there is always exactly one match.) The program finds the match, uses that password once on the target ciphertext and returns the card. No cipher is broken here. Honey encryption protects a weak password only while the attacker has no way to check a guess, and one known card is such a way.',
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
    goal: 'Two cards were encrypted with the same weak password, and you know the first one. Find the second one.',
    intro:
      'With honey encryption, every wrong password gives a card that looks valid, so trying all the passwords on one ciphertext does not show which one is right. Exhibit 6 shows what changes when the attacker already knows one of the encrypted cards. Here your own Python program is that attacker.',
    rules:
      `Every game has a new password from the same list of ${DICTIONARY_SIZE}, two new cards and new random values. Your program must call oracle.info() once and oracle.decrypt(password) once, and return the target card as ${CARD_BYTES} bytes. You win when the password you used is the shared one and the card you return is the target card. A second call, a password that is not in the list, an answer that is not ${CARD_BYTES} digits with a correct check digit, an error or a game longer than 4 seconds stops the batch, and it never counts as a win. Only oracle calls are counted: your program may do its own calculations with the two ciphertexts.`,
    runtimeHint:
      'Every game runs your program again from the start, with a new password and new cards. Python runs in a separate worker on this page; a game that takes longer than 4 seconds is stopped, and the next Run starts clean.',
    traceHint:
      'The calls that your program made in the last game and what they returned. After a loss, the right password and the target card are not shown.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Before you run anything, write down how often the starter should win.',
        'Run the starter and read the two cards that it prints. Do both have a correct check digit?',
        'Write a test that finds the shared password, and run 20 games.',
        'Explain why your test works, and why checking the check digit does not.',
      ],
      handIn:
        'Your program, your wins out of 20 games, and two or three sentences that explain why a card that looks valid proves nothing about the password, but a card you already know does.',
    },
    defaultTrials: 10,
    maxTrials: 20,
    pythonKit: {
      href: 'honey-encryption-python-kit.zip',
      label: 'Download the Python kit',
    },
    exportFilename: 'honey-encryption-known-plaintext.json',
    onMount: (mounted) => {
      // The starter prints. The printed-text box and its section share one name, which axe reports
      // as two landmarks with the same name, so the box gets a name of its own.
      const printed = mounted.querySelector('#student-output');
      printed?.removeAttribute('aria-labelledby');
      printed?.setAttribute('aria-label', 'Printed text of the last game');
    },
  });
}
