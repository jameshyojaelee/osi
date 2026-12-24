import assert from 'node:assert/strict';
import test from 'node:test';
import {
  buildDigestMarkdown,
  classifyIssues,
  filterActionablePrs,
  latestFailingWorkflows,
  sanitizeCell,
} from './triage-digest.mjs';

const NOW = Date.parse('2026-12-25T14:00:00Z');

test('sanitizeCell neutralizes mentions, pipes, brackets, and newlines', () => {
  const dirty = 'Fix @everyone [click](evil) | col\nnext';
  const clean = sanitizeCell(dirty);
  assert.ok(!clean.includes('\n'));
  assert.ok(!clean.includes('@everyone'));
  assert.ok(clean.includes('@\u200beveryone'));
  assert.ok(clean.includes('\\|'));
  assert.ok(clean.includes('\\['));
});

test('filterActionablePrs ignores fresh green bot PRs but keeps failing or stale bot PRs and human PRs', () => {
  const prs = [
    { author: 'dependabot[bot]', ciFailed: false, updatedAt: '2026-12-24T12:00:00Z' },
    { author: 'dependabot[bot]', ciFailed: true, updatedAt: '2026-12-24T12:00:00Z' },
    { author: 'renovate[bot]', ciFailed: false, updatedAt: '2026-12-10T12:00:00Z' },
    { author: 'contributor', ciFailed: false, updatedAt: '2026-12-25T10:00:00Z' },
  ];
  const kept = filterActionablePrs(prs, NOW);
  assert.equal(kept.length, 3);
  assert.equal(kept[0].ciFailed, true);
  assert.equal(kept[1].author, 'renovate[bot]');
  assert.equal(kept[2].author, 'contributor');
});

test('classifyIssues separates unanswered issues from waiting-on-author issues', () => {
  const { needsReply, waitingOnAuthor } = classifyIssues(
    [
      { number: 1, author: 'alice', commentCount: 0, lastCommentAuthor: null },
      { number: 2, author: 'bob', commentCount: 2, lastCommentAuthor: 'jameshyojaelee' },
      { number: 3, author: 'jameshyojaelee', commentCount: 0, lastCommentAuthor: null },
      { number: 4, author: 'jameshyojaelee', commentCount: 1, lastCommentAuthor: 'carol' },
    ],
    'jameshyojaelee'
  );
  assert.deepEqual(
    needsReply.map((i) => i.number),
    [1, 3, 4]
  );
  assert.deepEqual(
    waitingOnAuthor.map((i) => i.number),
    [2]
  );
});

test('latestFailingWorkflows ignores already-recovered workflows', () => {
  const runs = [
    {
      workflow_id: 1,
      name: 'CI',
      status: 'completed',
      conclusion: 'failure',
      created_at: '2026-12-25T08:00:00Z',
      html_url: 'https://example.org/1',
    },
    {
      workflow_id: 1,
      name: 'CI',
      status: 'completed',
      conclusion: 'success',
      created_at: '2026-12-25T10:00:00Z',
      html_url: 'https://example.org/2',
    },
    {
      workflow_id: 2,
      name: 'Release',
      status: 'completed',
      conclusion: 'failure',
      created_at: '2026-12-25T11:00:00Z',
      html_url: 'https://example.org/3',
    },
  ];
  const failing = latestFailingWorkflows(runs, NOW);
  assert.equal(failing.length, 1);
  assert.equal(failing[0].workflow, 'Release');
});

test('buildDigestMarkdown returns null when nothing needs attention and formats alert when items exist', () => {
  const quiet = buildDigestMarkdown({
    maintainer: 'jameshyojaelee',
    prs: [],
    needsReplyIssues: [],
    waitingIssues: [{ repo: 'FigSmith', number: 9, title: 'Waiting', updatedAt: '2026-12-24T00:00:00Z', url: 'https://example.org/9' }],
    failingCi: [],
    repoCount: 10,
    nowMs: NOW,
  });
  assert.equal(quiet, null);

  const alert = buildDigestMarkdown({
    maintainer: 'jameshyojaelee',
    prs: [],
    needsReplyIssues: [
      {
        repo: 'FigSmith',
        number: 3,
        title: 'Sample issue',
        author: 'alice',
        updatedAt: '2026-12-24T00:00:00Z',
        url: 'https://github.com/jameshyojaelee/FigSmith/issues/3',
      },
    ],
    waitingIssues: [],
    failingCi: [],
    repoCount: 10,
    nowMs: NOW,
  });
  assert.ok(alert.startsWith('@jameshyojaelee — **OpenScienceInfra Triage Digest (2026-12-25)**'));
  assert.ok(alert.includes('FigSmith'));
  assert.ok(alert.includes('#3'));
});
