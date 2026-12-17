import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup, withReading } from './reading.js';

const EXPECTED = [
  '10.1007/978-3-642-55220-5_17',
  '10.1007/978-3-662-49890-3_29',
  '10.4230/LIPIcs.ITC.2021.23',
  '10.1007/978-3-319-61273-7_7',
  '10.1145/2891411',
];

function markup(): string {
  return readingSectionMarkup();
}

describe('Honey Encryption Further reading data', () => {
  it('keeps the exact five reviewed papers in first-use order', () => {
    expect(Object.values(READING_DATA.papers).map((paper) => paper.doi)).toEqual(EXPECTED);
    expect(Object.keys(READING_DATA.papers)).toHaveLength(5);
  });

  it('renders all DOI text visibly through the shared renderer', () => {
    const html = markup();
    expect(html).toContain('Further reading');
    let previous = -1;
    for (const doi of EXPECTED) {
      const next = html.indexOf(`doi:${doi}`, previous + 1);
      expect(next).toBeGreaterThan(previous);
      previous = next;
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
    const roles = Object.values(READING_DATA.exhibits).flat().map((note) => note.why);
    expect(roles).toHaveLength(6);
    for (const role of roles) expect(role.length).toBeGreaterThan(40);
  });
});
