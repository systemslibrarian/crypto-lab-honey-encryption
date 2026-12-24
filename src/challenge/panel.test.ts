import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { PYTHON_KNOWN_PAIR, PYTHON_STARTER, exercise } from '../student-challenge.js';
import { DECRYPT_BUDGET, DICTIONARY_SIZE, INFO_BUDGET } from './known-plaintext-recovery.js';

const read = (path: string): string => readFileSync(resolve(path), 'utf8');

describe('Challenge panel text', () => {
  it('shows the kit starter and worked solution', () => {
    expect(PYTHON_STARTER).toBe(read('python/starters/recover.py'));
    expect(PYTHON_KNOWN_PAIR).toBe(read('python/solutions/known_pair.py'));
    expect(exercise.python?.starter).toBe(PYTHON_STARTER);
    expect(exercise.worked?.pythonSource).toBe(PYTHON_KNOWN_PAIR);
  });

  it('gives no answer before the worked solution', () => {
    // The starter guesses: it has a TODO and never compares two cards.
    expect(PYTHON_STARTER).toContain('# TODO');
    expect(PYTHON_STARTER).not.toMatch(/==|\bfor\b|\.index\(/);
    expect(exercise.card?.predict.trim().endsWith('?')).toBe(true);
    const before = [exercise.description, exercise.inputHint, exercise.python?.apiHint, exercise.card?.game, exercise.card?.predict].join(' ');
    expect(before).not.toMatch(/match|equal|compare/i);
  });

  it('states the game numbers that the code uses', () => {
    expect(exercise.metric.explanation).toContain(`probability 1/${DICTIONARY_SIZE}`);
    expect(exercise.card?.budget).toContain(`${DECRYPT_BUDGET} call to oracle.decrypt`);
    expect(exercise.card?.budget).toContain(`${INFO_BUDGET} free call to oracle.info`);
  });
});

describe('take-home Python kit', () => {
  it('ships the helpers that the page loads and the page time limit', () => {
    expect(read('python/labkit/helpers.py')).toBe(read('node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py'));
    expect(read('python/run_game.py')).toContain('TIME_LIMIT = 4.0 ');
  });

  it('refuses a program that asks the oracle for the password', () => {
    const run = spawnSync('python3', ['-c', [
      'import sys',
      'sys.path.insert(0, "python")',
      'import oracle, run_game',
      'source = "def recover(oracle):\\n    return oracle.decrypt(oracle._true_password)\\n"',
      'try:',
      '    run_game.Runner(source).play(oracle.Game())',
      'except run_game.GameStopped as stop:',
      '    print(stop)',
    ].join('\n')], { encoding: 'utf8', timeout: 60_000, env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } });
    expect(run.stdout, run.stderr).toContain("The oracle has no method '_true_password'");
  });
});
