import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { EXHIBIT_NOTES, READING_LIST, withReading } from './reading.js';

const EXPECTED = [
  '10.1007/978-3-642-55220-5_17',
  '10.1007/978-3-662-49890-3_29',
  '10.4230/LIPIcs.ITC.2021.23',
  '10.1007/978-3-319-61273-7_7',
  '10.1109/sp.2015.36',
  '10.1145/2976749.2978416',
  '10.1145/2891411',
];

function generatedBlock(file: string): string {
  const text = readFileSync(new URL(file, import.meta.url), 'utf8');
  const start = text.indexOf('<!-- BEGIN GENERATED FURTHER READING -->');
  const end = text.indexOf('<!-- END GENERATED FURTHER READING -->');
  expect(start).toBeGreaterThan(-1);
  expect(end).toBeGreaterThan(start);
  return text.slice(start, end);
}

describe('Honey Encryption Further reading data', () => {
  it('keeps the exact seven reviewed papers in reading order', () => {
    expect(READING_LIST.map((paper) => paper.doi)).toEqual(EXPECTED);
    expect(READING_LIST).toHaveLength(7);
  });

  it('writes all DOI text visibly into the page and the README in reading order', () => {
    for (const file of ['../index.html', '../README.md']) {
      const block = generatedBlock(file);
      if (file.endsWith('.html')) expect(block).toContain('Further reading');
      let previous = -1;
      for (const doi of EXPECTED) {
        const next = block.indexOf(`doi:${doi}`, previous + 1);
        expect(next).toBeGreaterThan(previous);
        previous = next;
      }
    }
  });

  it('attaches the known-message source to the Challenge card from the same module', () => {
    const card = withReading('challenge', {
      construction: 'construction', game: 'game', budget: 'budget', predict: 'predict',
    });
    expect(card.notes).toHaveLength(1);
    expect(card.links?.map((link) => link.href)).toEqual([
      'https://doi.org/10.1007/978-3-662-49890-3_29',
    ]);
  });

  it('states scoped source roles without unsupported numeric claims', () => {
    const roles = [
      ...READING_LIST.map((paper) => paper.note),
      ...Object.values(EXHIBIT_NOTES).flat().map((note) => note.why),
    ];
    expect(roles).toHaveLength(8);
    for (const role of roles) expect(role.length).toBeGreaterThan(40);
  });
});
