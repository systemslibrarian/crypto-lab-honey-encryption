/** Tier-A mutations for every known-plaintext recovery acceptance condition. */
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  cpSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const temporary = mkdtempSync(join(tmpdir(), 'honey-encryption-challenge-mutations-'));
const sourceFile = 'src/challenge/known-plaintext-recovery.ts';
const testFile = 'src/challenge/known-plaintext-recovery.test.ts';
const original = readFileSync(join(root, sourceFile), 'utf8');

const contractOwner = 'pins one target decryption, a 32-password dictionary and an exact 16-byte decimal answer';
const recoveryOwner = 'accepts the known-plaintext selection and rejects a blind dictionary choice';
const schemaOwner = 'enforces strict info, dictionary, decrypt and result schemas';
const evidenceOwner = 'requires exact card equality, the known match and an independent target decryption';
const fixtureOwner = 'gives the cards of the shared Python fixture for all 32 passwords';
const infoOwner = 'info() gives the public values and neither the password nor the target card';
const freshOwner = 'draws every secret of a game fresh from the secure random source';
const decisionsOwner = 'decides every shared page and kit case with the shared words';
const explainOwner = 'names the first condition that failed';

const mutations = [
  ['card width reduced', 'export const CARD_BYTES = 16;', 'export const CARD_BYTES = 15;', contractOwner],
  ['dictionary size reduced', 'export const DICTIONARY_SIZE = 32;', 'export const DICTIONARY_SIZE = 31;', contractOwner],
  ['target budget widened', 'export const DECRYPT_BUDGET = 1;', 'export const DECRYPT_BUDGET = 2;', contractOwner],
  ['second info call accepted', 'publicLimit: INFO_BUDGET,', 'publicLimit: 2,', schemaOwner],
  [
    '15-byte answer accepted',
    "readBytes(value, where, { exact: CARD_BYTES });",
    "readBytes(value, where, { exact: CARD_BYTES - 1 });",
    schemaOwner,
  ],
  [
    'non-decimal answer admitted',
    "if (!/^\\d{16}$/.test(card)) {",
    "if (!/^[0-9A-Za-z]{16}$/.test(card)) {",
    schemaOwner,
  ],
  [
    'invalid Luhn answer admitted',
    'if (!luhnValid(card)) {',
    'if (false && !luhnValid(card)) {',
    schemaOwner,
  ],
  [
    'outside password admitted',
    'if (!trial.dictionary.includes(argument)) {',
    'if (false && !trial.dictionary.includes(argument as string)) {',
    schemaOwner,
  ],
  [
    'target oracle decrypts known ciphertext',
    'return cardBytes(Number(hdec(argument, trial.targetCiphertext, ACCOUNT_BASE)));',
    'return cardBytes(Number(hdec(argument, trial.knownCiphertext, ACCOUNT_BASE)));',
    recoveryOwner,
  ],
  [
    'exact card comparison inverted',
    'const exactCard = answerText === expectedText;',
    'const exactCard = answerText !== expectedText;',
    evidenceOwner,
  ],
  [
    'known-pair comparison inverted',
    '&& independentlyDecrypt(chosen, knownCiphertext) === knownAccount;',
    '&& independentlyDecrypt(chosen, knownCiphertext) !== knownAccount;',
    evidenceOwner,
  ],
  [
    'target reproduction comparison inverted',
    '&& cardFromAccount(independentlyDecrypt(chosen, targetCiphertext)) === answerText;',
    '&& cardFromAccount(independentlyDecrypt(chosen, targetCiphertext)) !== answerText;',
    evidenceOwner,
  ],
  [
    'exact-card condition removed from win',
    'won: exactCard\n      && knownPairMatches',
    'won: true\n      && knownPairMatches',
    evidenceOwner,
  ],
  [
    'known-pair condition removed from win',
    '&& knownPairMatches\n      && targetDecryptsToAnswer',
    '&& targetDecryptsToAnswer',
    evidenceOwner,
  ],
  [
    'target reproduction condition removed from win',
    '&& targetDecryptsToAnswer\n      && infoCalls === INFO_BUDGET',
    '&& infoCalls === INFO_BUDGET',
    evidenceOwner,
  ],
  [
    'info-call condition removed from win',
    '&& infoCalls === INFO_BUDGET\n      && decryptCalls === DECRYPT_BUDGET',
    '&& decryptCalls === DECRYPT_BUDGET',
    evidenceOwner,
  ],
  [
    'decrypt-call condition removed from win',
    '&& decryptCalls === DECRYPT_BUDGET,',
    ',',
    evidenceOwner,
  ],
  [
    'password always the first one',
    'const trueIndex = options.trueIndex ?? Number(randomBelow(BigInt(dictionary.length)));',
    'const trueIndex = options.trueIndex ?? 0;',
    freshOwner,
  ],
  [
    'password drawn with Math.random',
    'const trueIndex = options.trueIndex ?? Number(randomBelow(BigInt(dictionary.length)));',
    'const trueIndex = options.trueIndex ?? Math.floor(Math.random() * dictionary.length);',
    freshOwner,
  ],
  [
    'same target card in every game',
    'options.targetAccount ?? Number(randomBelow(ACCOUNT_BASE)),',
    'options.targetAccount ?? 424242424,',
    freshOwner,
  ],
  [
    'candidates out of step with the dictionary',
    'known_candidates: trial.knownCandidates.map((candidate) => candidate.slice()),',
    'known_candidates: trial.knownCandidates.map((candidate) => candidate.slice()).reverse(),',
    fixtureOwner,
  ],
  [
    'info gives the target card away',
    'target_ciphertext: wireCiphertext(trial.targetCiphertext),',
    'target_ciphertext: wireCiphertext(trial.targetCiphertext), ...{ target_card: expectedTargetCard.slice() },',
    infoOwner,
  ],
  [
    'info argument accepted',
    'if (!noArgument(argument)) throw',
    'if (false && !noArgument(argument)) throw',
    schemaOwner,
  ],
  [
    'password that is not text reaches the dictionary check',
    "if (typeof argument !== 'string') {",
    "if (false && typeof argument !== 'string') {",
    schemaOwner,
    ['if (!trial.dictionary.includes(argument)) {', 'if (!trial.dictionary.includes(argument as string)) {'],
    ['hdec(argument, trial.targetCiphertext, ACCOUNT_BASE)', 'hdec(argument as string, trial.targetCiphertext, ACCOUNT_BASE)'],
  ],
  [
    'loss explained as a win',
    'title: result.won ? WORDS.titles.won : WORDS.titles.lost,',
    'title: WORDS.titles.won,',
    decisionsOwner,
  ],
  [
    'wrong password explained as a wrong card',
    'return result.knownPairMatches ? details.wrong_card : details.wrong_password;',
    'return result.knownPairMatches ? details.wrong_password : details.wrong_card;',
    explainOwner,
  ],
  [
    'missing decrypt call not named',
    'if (result.decryptCalls !== DECRYPT_BUDGET) return details.no_decrypt;',
    '',
    explainOwner,
  ],
];

function run(command, args) {
  return spawnSync(command, args, {
    cwd: temporary,
    encoding: 'utf8',
    timeout: 600_000,
    maxBuffer: 32 * 1024 * 1024,
  });
}

function requirePass(command, args, label) {
  const result = run(command, args);
  if (result.error || result.status !== 0) {
    throw new Error(`${label}\n${result.stdout}\n${result.stderr}`);
  }
  return result;
}

function artifactHash() {
  const dist = join(temporary, 'dist');
  const files = [];
  const walk = (directory) => {
    for (const entry of readdirSync(directory).sort()) {
      const path = join(directory, entry);
      if (statSync(path).isDirectory()) walk(path);
      else files.push(path);
    }
  };
  walk(dist);
  const hash = createHash('sha256');
  for (const file of files) {
    hash.update(relative(dist, file));
    hash.update(readFileSync(file));
  }
  return hash.digest('hex');
}

const build = () => {
  requirePass('npm', ['run', 'build'], 'production build failed');
  return artifactHash();
};
const test = () => run('npx', ['vitest', 'run', testFile]);
const restore = () => writeFileSync(join(temporary, sourceFile), original);
const skipped = new Set([
  '.git', 'node_modules', 'dist', 'coverage', 'test-results', 'playwright-report',
  'mutation-logs', '__pycache__',
]);
const evidence = {
  recordedAt: new Date().toISOString(),
  source: sourceFile,
  expectedMutationCount: mutations.length,
  baselinePassed: false,
  baselineArtifactSha256: '',
  sourceSha256: createHash('sha256').update(original).digest('hex'),
  mutations: [],
  restored: false,
  restoredArtifactSha256: '',
  allKilled: false,
};

try {
  cpSync(root, temporary, {
    recursive: true,
    filter: (path) => !relative(root, path).split(/[\\/]/).some((part) => skipped.has(part)),
  });
  symlinkSync(join(root, 'node_modules'), join(temporary, 'node_modules'), 'dir');

  const baselineTest = test();
  if (baselineTest.status !== 0) {
    throw new Error(`baseline focused test failed\n${baselineTest.stdout}\n${baselineTest.stderr}`);
  }
  evidence.baselinePassed = true;
  evidence.baselineArtifactSha256 = build();

  for (const [name, before, after, owner, ...typeFixes] of mutations) {
    restore();
    const current = readFileSync(join(temporary, sourceFile), 'utf8');
    if (current.split(before).length !== 2) {
      throw new Error(`${name}: mutation anchor must occur exactly once`);
    }
    let mutant = current.replace(before, () => after);
    // Extra replacements only keep the mutant compiling; each must occur exactly once too.
    for (const [from, to] of typeFixes) {
      if (mutant.split(from).length !== 2) {
        throw new Error(`${name}: type fix anchor must occur exactly once`);
      }
      mutant = mutant.replace(from, () => to);
    }
    writeFileSync(join(temporary, sourceFile), mutant);
    const mutantArtifactSha256 = build();
    if (mutantArtifactSha256 === evidence.baselineArtifactSha256) {
      throw new Error(`${name}: production artifact did not change`);
    }
    const result = test();
    const output = (result.stdout + result.stderr).replace(/\x1b\[[0-9;]*m/g, '');
    // The named owner itself must be among the failed tests, not only appear in the output.
    const ownerFailed = output.split('\n').some((line) => line.includes('FAIL') && line.includes(owner));
    if (result.status === 0 || !ownerFailed || !/AssertionError|expected|Error:/.test(output)) {
      throw new Error(`${name}: named owner did not kill the mutant\n${output}`);
    }
    evidence.mutations.push({ name, owner, mutantArtifactSha256, killed: true });
    console.log(`KILLED: ${name} (${owner}).`);
  }

  restore();
  const restoredTest = test();
  evidence.restoredArtifactSha256 = build();
  evidence.restored = restoredTest.status === 0
    && evidence.restoredArtifactSha256 === evidence.baselineArtifactSha256
    && readFileSync(join(temporary, sourceFile), 'utf8') === original
    && readFileSync(join(root, sourceFile), 'utf8') === original;
  if (!evidence.restored) {
    throw new Error('restoration did not return the exact source, artifact and passing test');
  }
  evidence.allKilled = evidence.mutations.length === mutations.length;
  writeFileSync(
    join(root, 'mutation-evidence-challenge.json'),
    `${JSON.stringify(evidence, null, 2)}\n`,
  );
  console.log(`All ${mutations.length} Challenge mutations were killed; exact artifact and focused tests restored.`);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}
