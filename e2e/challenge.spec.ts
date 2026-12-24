import { readFileSync } from 'node:fs';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';

const SOLUTION = readFileSync(
  new URL('../python/solutions/known_pair.py', import.meta.url),
  'utf8',
);
const STARTER = readFileSync(
  new URL('../python/starters/recover.py', import.meta.url),
  'utf8',
);
const WORDS = JSON.parse(readFileSync(
  new URL('../python/fixtures/messages.json', import.meta.url),
  'utf8',
)) as {
  errors: Record<string, string>;
  titles: Record<string, string>;
  details: Record<string, string>;
};
const BLIND = [
  'def recover(oracle) -> bytes:',
  '    info = oracle.info()',
  '    return oracle.decrypt(info["dictionary"][0])',
  '',
].join('\n');

async function runBatch(page: Page, source: string, trials: number): Promise<number> {
  await page.locator('#student-code').fill(source);
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect.poll(
    () => page.locator('#student-state').getAttribute('data-state'),
    { timeout: 180_000 },
  ).toMatch(/^(complete|error)$/);
  const state = await page.locator('#student-state').getAttribute('data-state');
  if (state === 'error') {
    throw new Error(`Challenge run failed: ${await page.locator('#student-state').innerText()}`);
  }
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

async function runForError(page: Page, source: string): Promise<void> {
  const previousId = await page.locator('#student-state').getAttribute('data-run-id');
  await page.locator('#student-code').fill(source);
  await page.locator('#student-run').click();
  if (previousId) {
    await expect(page.locator('#student-state')).not.toHaveAttribute('data-run-id', previousId, {
      timeout: 180_000,
    });
  }
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', {
    timeout: 180_000,
  });
}

test.describe('Python Honey Encryption known-plaintext Challenge', () => {
  test.describe.configure({ mode: 'serial', timeout: 180_000 });

  test('uses the shared panel, exact callout, strict order and lazy runtime', async ({ page }) => {
    const pyodideRequests: string[] = [];
    page.on('request', (request) => {
      if (request.url().includes('/pyodide/')) pyodideRequests.push(request.url());
    });
    await page.goto('.');
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText(
      '🎯 Challenge — write your own attack in Python and measure it →',
    );
    await expect(page.locator('main #challenge')).toHaveCount(0);
    await expect(page.locator('#further-reading')).toBeVisible();
    await expect(page.locator('main #further-reading')).toHaveCount(0);
    await expect(page.locator('#further-reading h2')).toHaveText('Further reading');
    await expect(page.locator('#further-reading li')).toHaveCount(7);
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Recover');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('#student-code')).toHaveValue(/^def recover\(oracle\) -> bytes:/);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute(
      'href',
      'honey-encryption-python-kit.zip',
    );
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) =>
      nodes.map((node) => (node as HTMLElement).dataset.challengePart),
    )).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    expect(pyodideRequests).toEqual([]);
  });

  test('canonicalizes both published legacy Challenge anchors', async ({ page }) => {
    for (const anchor of ['student-adversary', 'attack-challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#challenge h2').first()).toHaveText('Challenge');
    }
  });

  test('recovers every fresh target and keeps the blind control near 1/32', async ({ page }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' });
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const firstId = await page.locator('#student-state').getAttribute('data-run-id');
    await expect(page.locator('#student-stat-explanation')).toContainText('1/32');

    const blindWins = await runBatch(page, BLIND, 20);
    expect(blindWins).toBeLessThanOrEqual(5);
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(firstId);
  });

  test('runs the starter, names the loss and keeps landmark names apart', async ({ page }) => {
    await page.goto('./#challenge');
    await expect(page.locator('#student-code')).toHaveValue(STARTER);
    await expect(page.locator('#student-contract')).toContainText('How often does a program win');
    const wins = await runBatch(page, STARTER, 20);
    expect(wins).toBeLessThanOrEqual(5);
    await expect(page.locator('#student-output')).toContainText('known card:');
    await expect(page.locator('#student-output')).toHaveAttribute('aria-label', 'Printed text of the last game');

    // This program always loses: it returns the card it already knows.
    const known = [
      'def recover(oracle) -> bytes:',
      '    info = oracle.info()',
      '    print(len(info["dictionary"]), "passwords")',
      '    oracle.decrypt(info["dictionary"][0])',
      '    return info["known_card"]',
      '',
    ].join('\n');
    expect(await runBatch(page, known, 10)).toBe(0);
    await expect(page.locator('#student-trial strong')).toHaveText(WORDS.titles.lost!);
    await expect(page.locator('#student-output')).toContainText('32 passwords');
    const results = await new AxeBuilder({ page }).include('#challenge').analyze();
    expect(results.violations).toEqual([]);

    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    await expect(page.locator('#student-trial strong')).toHaveText(WORDS.titles.won!);
    await expect(page.locator('#student-trial')).toContainText('You used the shared password');
  });

  test('stops the batch at the first broken rule, even when the program catches it', async ({ page }) => {
    await page.goto('./#challenge');
    const attack = [
      '    info = oracle.info()',
      '    i = info["known_candidates"].index(info["known_card"])',
      '    return oracle.decrypt(info["dictionary"][i])',
      '',
    ].join('\n');
    await runForError(page, `def recover(oracle) -> bytes:\n    try:\n        oracle.decrypt(5)\n    except Exception:\n        pass\n${attack}`);
    await expect(page.locator('#student-state')).toContainText(WORDS.errors.decrypt_type!);
    await expect(page.locator('#student-wins')).toHaveText('0');

    await runForError(page, 'def recover(oracle) -> bytes:\n    return oracle.decrypt("password-0032")\n');
    await expect(page.locator('#student-state')).toContainText(WORDS.errors.decrypt_outside!);

    await runForError(page, 'def recover(oracle) -> bytes:\n    oracle.info()\n    return b"4000001234567890"\n');
    await expect(page.locator('#student-state')).toContainText(WORDS.errors.answer_luhn!);

    // A bytearray and a list of byte values are bytes for the page, as in the kit.
    expect(await runBatch(page, `def recover(oracle) -> bytes:\n${attack.replace('return oracle', 'return list(oracle').replace('[i])', '[i]))')}`, 10)).toBe(10);
  });

  test('preserves a fresh result on no-op events, retires edits and reruns freshly', async ({ page }) => {
    await page.goto('./#challenge');
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);

    await page.locator('#student-code').fill(`${SOLUTION}\n# actual edit\n`);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');

    await page.locator('#student-run').click();
    const second = await page.locator('#student-state').getAttribute('data-run-id');
    expect(second).not.toBe(first);
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', second!);
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  });

  test('names student exceptions, wrong types and timeouts, then recovers cleanly', async ({ page }) => {
    await page.goto('./#challenge');
    await runForError(page, 'def recover(oracle) -> bytes:\n    raise RuntimeError("student marker")\n');
    await expect(page.locator('#student-state')).toContainText('student marker');

    await runForError(page, 'def recover(oracle) -> bytes:\n    return "not bytes"\n');
    await expect(page.locator('#student-state')).toContainText('must be a byte array');

    await runForError(page, 'def recover(oracle) -> bytes:\n    while True:\n        pass\n');
    await expect(page.locator('#student-state')).toContainText(/time limit|timed out/i);
    expect(await runBatch(page, SOLUTION, 10)).toBe(10);
  });

  test('fails closed when the runtime cannot load and still offers the kit', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.abort());
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(BLIND);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 120_000 });
    await expect(page.locator('#student-state')).toContainText(/load|runtime|Python/i);
    await expect(page.locator('#student-python-kit a')).toBeVisible();
  });

  test('refuses oversized share code and never executes imported fragments', async ({ page, context }) => {
    await page.goto('./#challenge');
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\n${BLIND}`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
    await expect(page.locator('#student-share-link')).toBeHidden();

    const second = await context.newPage();
    const requested: string[] = [];
    second.on('request', (request) => requested.push(request.url()));
    await second.goto(`${page.url().split('#')[0]}#share=not-really-base64!!`);
    await expect(second.locator('#student-share-status')).toContainText('damaged');
    await expect(second.locator('#student-completed')).toHaveText('0');
    expect(requested.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [
    { name: 'desktop', width: 1280, height: 900 },
    { name: '380px', width: 380, height: 900 },
    { name: '320px', width: 320, height: 900 },
  ]) {
    test(`has no Challenge or reading axe/reflow failures at ${viewport.name}`, async ({ page }) => {
      await page.setViewportSize({ width: viewport.width, height: viewport.height });
      await page.goto('./#challenge');
      expect(await runBatch(page, SOLUTION, 10)).toBe(10);
      const results = await new AxeBuilder({ page })
        .include('#challenge')
        .include('#further-reading')
        .analyze();
      expect(results.violations).toEqual([]);
      const overflow = await page.locator('#challenge, #further-reading').evaluateAll((nodes) =>
        nodes.filter((node) => node.scrollWidth > node.clientWidth + 1).map((node) => node.id),
      );
      expect(overflow).toEqual([]);
    });
  }
});
