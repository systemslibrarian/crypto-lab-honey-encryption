import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** The exact five sources selected and registry-verified during search batch 4. */
export const READING_DATA = {
  papers: {
    original: {
      doi: '10.1007/978-3-642-55220-5_17',
      cite: 'Ari Juels and Thomas Ristenpart, “Honey Encryption: Security Beyond the Brute-Force Bound,” EUROCRYPT 2014, pp. 293–310',
      short: 'Juels and Ristenpart (2014)',
      library: 'EP2014-0155',
      checkedUtc: '2026-12-14',
    },
    beyond: {
      doi: '10.1007/978-3-662-49890-3_29',
      cite: 'Joseph Jaeger, Thomas Ristenpart and Qiang Tang, “Honey Encryption Beyond Message Recovery Security,” EUROCRYPT 2016, pp. 758–788',
      short: 'Jaeger, Ristenpart and Tang (2016)',
      library: 'EP2016-0174',
      checkedUtc: '2026-12-14',
    },
    repeated: {
      doi: '10.4230/LIPIcs.ITC.2021.23',
      cite: 'Xinze Li, Qiang Tang and Zhenfeng Zhang, “Fooling an Unbounded Adversary with a Short Key, Repeatedly: The Honey Encryption Perspective,” ITC 2021, article 23',
      short: 'Li, Tang and Zhang (2021)',
      library: 'CL12361',
      checkedUtc: '2026-12-14',
    },
    language: {
      doi: '10.1007/978-3-319-61273-7_7',
      cite: 'Marc Beunardeau, Houda Ferradi, Rémi Géraud and David Naccache, “Honey Encryption for Language,” ACNS 2017, pp. 127–144',
      short: 'Beunardeau et al. (2017)',
      library: 'EP2017-0031',
      checkedUtc: '2026-12-14',
    },
    passwords: {
      doi: '10.1145/2891411',
      cite: 'Blase Ur et al., “Design and Evaluation of a Data-Driven Password Meter,” CHI 2016, pp. 3775–3786',
      short: 'Ur et al. (2016)',
      library: 'CL19293',
      checkedUtc: '2026-12-14',
    },
  },
  exhibits: {
    'honey-construction': [
      { paper: 'original', why: 'Defines DTE-then-encrypt, the wrong-password decoy goal and the distribution assumptions implemented by exhibits 2–5.' },
    ],
    'limits-and-challenge': [
      { paper: 'beyond', why: 'Supplies the stronger security notions and the known-message impossibility boundary demonstrated by exhibit 6 and the Challenge.' },
    ],
    'repeated-use': [
      { paper: 'repeated', why: 'Places repeated use under explicit definitions rather than treating one-ciphertext message-recovery security as automatically reusable.' },
    ],
    'distribution-model': [
      { paper: 'language', why: 'Shows that natural-language messages require a distribution-specific encoder; the uniform card encoder here is not a language model.' },
    ],
    'password-model': [
      { paper: 'passwords', why: 'Provides empirical password-policy context only; it is not used as a honey-encryption security theorem.' },
    ],
    challenge: [
      { paper: 'beyond', why: 'The Challenge deliberately supplies a known plaintext under the same low-entropy key, restoring the recognition test the paper identifies as an unavoidable limit.' },
    ],
  },
  labels: {
    'honey-construction': 'Exhibits 2–5 — DTE-then-encrypt',
    'limits-and-challenge': 'Exhibit 6 — known-message limit',
    'repeated-use': 'Repeated-use boundary',
    'distribution-model': 'Distribution-model boundary',
    'password-model': 'Password-model boundary',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export const READING_ORDER = [
  'honey-construction',
  'limits-and-challenge',
  'repeated-use',
  'distribution-model',
  'password-model',
  'challenge',
] as const;

export function withReading(
  exhibit: keyof typeof READING_DATA.exhibits,
  card: Omit<StudentExerciseCard, 'notes' | 'links'>,
): StudentExerciseCard {
  return withReadingNotes(READING_DATA, exhibit, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA, { exhibitOrder: READING_ORDER });
}
