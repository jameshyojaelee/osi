#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const BOT_LOGINS = new Set([
  'dependabot[bot]',
  'renovate[bot]',
  'github-actions[bot]',
  'pre-commit-ci[bot]',
]);

export const TRACKING_ISSUE_TITLE = 'OpenScienceInfra Daily Triage Digest';
export const TRACKING_LABEL = 'triage-digest';
const MS_PER_DAY = 24 * 60 * 60 * 1000;

export function sanitizeCell(raw, maxLen = 96) {
  const cleaned = String(raw ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/@(?=[a-zA-Z0-9_-])/g, '@\u200b')
    .replace(/[|`<>[\]]/g, (ch) => `\\${ch}`)
    .trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

export function formatAge(isoTimestamp, nowMs = Date.now()) {
  const ts = Date.parse(isoTimestamp);
  if (!Number.isFinite(ts)) return '?';
  const diffHours = Math.max(0, Math.floor((nowMs - ts) / (60 * 60 * 1000)));
  if (diffHours < 24) return `${diffHours}h`;
  return `${Math.floor(diffHours / 24)}d`;
}

export function isStale(isoTimestamp, days, nowMs = Date.now()) {
  const ts = Date.parse(isoTimestamp);
  if (!Number.isFinite(ts)) return false;
  return nowMs - ts >= days * MS_PER_DAY;
}

export function isBotLogin(login) {
  if (!login) return false;
  const lower = String(login).toLowerCase();
  return BOT_LOGINS.has(lower) || lower.endsWith('[bot]');
}

export function filterActionablePrs(prs, nowMs = Date.now()) {
  return prs.filter((pr) => {
    if (!isBotLogin(pr.author)) return true;
    return pr.ciFailed || isStale(pr.updatedAt, 7, nowMs);
  });
}

export function classifyIssues(issues, maintainer) {
  const maint = String(maintainer).toLowerCase();
  const needsReply = [];
  const waitingOnAuthor = [];
  for (const issue of issues) {
    const lastActor = (issue.lastCommentAuthor || issue.author || '').toLowerCase();
    if (lastActor !== maint) {
      needsReply.push(issue);
    } else if (issue.commentCount === 0 && (issue.author || '').toLowerCase() === maint) {
      needsReply.push({ ...issue, selfOpened: true });
    } else {
      waitingOnAuthor.push(issue);
    }
  }
  return { needsReply, waitingOnAuthor };
}

export function latestFailingWorkflows(runs, nowMs = Date.now()) {
  const latestByWorkflow = new Map();
  for (const run of runs) {
    if (run.status !== 'completed') continue;
    const key = run.workflow_id ?? run.name;
    const prev = latestByWorkflow.get(key);
    if (!prev || Date.parse(run.created_at) > Date.parse(prev.created_at)) {
      latestByWorkflow.set(key, run);
    }
  }
  const failing = [];
  for (const run of latestByWorkflow.values()) {
    if (
      ['failure', 'timed_out', 'startup_failure'].includes(run.conclusion) &&
      !isStale(run.created_at, 3, nowMs)
    ) {
      failing.push({
        workflow: run.name || `workflow-${run.workflow_id}`,
        conclusion: run.conclusion,
        createdAt: run.created_at,
        url: run.html_url,
      });
    }
  }
  return failing;
}

export function buildDigestMarkdown({
  maintainer,
  prs,
  needsReplyIssues,
  waitingIssues,
  failingCi,
  repoCount,
  nowMs = Date.now(),
}) {
  const actionableCount = prs.length + needsReplyIssues.length + failingCi.length;
  if (actionableCount === 0) {
    return null;
  }

  const dateStr = new Date(nowMs).toISOString().slice(0, 10);
  const lines = [
    `@${maintainer} — **OpenScienceInfra Triage Digest (${dateStr})**`,
    '',
    `Checked **${repoCount}** public OSI repos: **${prs.length}** open PR(s), **${needsReplyIssues.length}** open issue(s) needing attention, **${failingCi.length}** failing \`main\` workflow(s).`,
    '',
  ];

  if (prs.length > 0) {
    lines.push('### Open Pull Requests', '');
    lines.push('| Repo | PR | Author | Updated | Status |');
    lines.push('|---|---|---|---|---|');
    for (const pr of prs) {
      const status = [
        pr.draft ? 'draft' : 'ready',
        pr.ciFailed ? 'CI failing' : null,
      ]
        .filter(Boolean)
        .join(', ');
      lines.push(
        `| \`${sanitizeCell(pr.repo, 32)}\` | [#${pr.number} ${sanitizeCell(pr.title)}](${pr.url}) | \`${sanitizeCell(pr.author, 32)}\` | ${formatAge(pr.updatedAt, nowMs)} | ${status} |`
      );
    }
    lines.push('');
  }

  if (needsReplyIssues.length > 0) {
    lines.push('### Open Issues Needing Attention', '');
    lines.push('| Repo | Issue | Last Activity | Age | Note |');
    lines.push('|---|---|---|---|---|');
    for (const issue of needsReplyIssues) {
      const actor = issue.lastCommentAuthor || issue.author;
      const note = issue.selfOpened ? 'open task' : 'needs reply';
      lines.push(
        `| \`${sanitizeCell(issue.repo, 32)}\` | [#${issue.number} ${sanitizeCell(issue.title)}](${issue.url}) | \`${sanitizeCell(actor, 32)}\` | ${formatAge(issue.updatedAt, nowMs)} | ${note} |`
      );
    }
    lines.push('');
  }

  if (failingCi.length > 0) {
    lines.push('### Failing `main` CI Workflows', '');
    lines.push('| Repo | Workflow | Conclusion | Age |');
    lines.push('|---|---|---|---|');
    for (const ci of failingCi) {
      lines.push(
        `| \`${sanitizeCell(ci.repo, 32)}\` | [${sanitizeCell(ci.workflow)}](${ci.url}) | \`${sanitizeCell(ci.conclusion, 24)}\` | ${formatAge(ci.createdAt, nowMs)} |`
      );
    }
    lines.push('');
  }

  if (waitingIssues.length > 0) {
    lines.push(
      `<details><summary>${waitingIssues.length} other open issue(s) waiting on author</summary>`,
      ''
    );
    for (const issue of waitingIssues) {
      lines.push(
        `- \`${sanitizeCell(issue.repo, 32)}\` [#${issue.number} ${sanitizeCell(issue.title)}](${issue.url}) (updated ${formatAge(issue.updatedAt, nowMs)} ago)`
      );
    }
    lines.push('', '</details>', '');
  }

  return lines.join('\n').trim() + '\n';
}

async function ghFetch(url, { token, allowAnonFallback = false, method = 'GET', body } = {}) {
  const buildHeaders = (useToken) => {
    const headers = {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'osi-triage-digest/1.0',
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (useToken && token) {
      headers.Authorization = `Bearer ${token}`;
    }
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }
    return headers;
  };

  let res = await fetch(url, {
    method,
    headers: buildHeaders(Boolean(token)),
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (allowAnonFallback && token && (res.status === 401 || res.status === 403)) {
    res = await fetch(url, {
      method,
      headers: buildHeaders(false),
    });
  }

  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`GitHub API ${method} ${url} failed (${res.status}): ${text.slice(0, 200)}`);
  }
  return res.json();
}

async function fetchRepoOpenItems(owner, repo, token) {
  const items = await ghFetch(
    `https://api.github.com/repos/${owner}/${repo}/issues?state=open&per_page=100`,
    { token, allowAnonFallback: true }
  );
  if (!Array.isArray(items)) return { prs: [], issues: [] };
  const prs = [];
  const issues = [];
  for (const item of items) {
    // Skip the digest's own tracking issue so it never reports on itself
    const labels = Array.isArray(item.labels) ? item.labels.map((l) => l?.name) : [];
    if (labels.includes(TRACKING_LABEL) || item.title === TRACKING_ISSUE_TITLE) {
      continue;
    }
    if (item.pull_request) {
      prs.push({ repo, item });
    } else {
      issues.push({ repo, item });
    }
  }
  return { prs, issues };
}

async function getLastCommentAuthor(owner, repo, issueNumber, token) {
  const comments = await ghFetch(
    `https://api.github.com/repos/${owner}/${repo}/issues/${issueNumber}/comments?per_page=100`,
    { token, allowAnonFallback: true }
  );
  if (!Array.isArray(comments) || comments.length === 0) return null;
  return comments[comments.length - 1]?.user?.login ?? null;
}

async function checkPrCiFailed(owner, repo, prNumber, token) {
  try {
    const pr = await ghFetch(`https://api.github.com/repos/${owner}/${repo}/pulls/${prNumber}`, {
      token,
      allowAnonFallback: true,
    });
    const sha = pr?.head?.sha;
    if (!sha) return false;
    const checks = await ghFetch(
      `https://api.github.com/repos/${owner}/${repo}/commits/${sha}/check-runs?per_page=50`,
      { token, allowAnonFallback: true }
    );
    const runs = Array.isArray(checks.check_runs) ? checks.check_runs : [];
    return runs.some((r) => ['failure', 'timed_out', 'action_required'].includes(r.conclusion));
  } catch {
    return false;
  }
}

async function fetchRepoFailingCi(owner, repo, token, nowMs) {
  try {
    const data = await ghFetch(
      `https://api.github.com/repos/${owner}/${repo}/actions/runs?branch=main&per_page=15`,
      { token, allowAnonFallback: true }
    );
    const runs = Array.isArray(data.workflow_runs) ? data.workflow_runs : [];
    return latestFailingWorkflows(runs, nowMs).map((f) => ({ repo, ...f }));
  } catch (err) {
    console.warn(`Skipping CI check for ${owner}/${repo}: ${err.message}`);
    return [];
  }
}

async function ensureTrackingIssue(targetRepo, token) {
  const existing = await ghFetch(
    `https://api.github.com/repos/${targetRepo}/issues?state=open&labels=${encodeURIComponent(TRACKING_LABEL)}&per_page=10`,
    { token }
  );
  if (Array.isArray(existing) && existing.length > 0) {
    return existing[0].number;
  }
  try {
    await ghFetch(`https://api.github.com/repos/${targetRepo}/labels`, {
      token,
      method: 'POST',
      body: {
        name: TRACKING_LABEL,
        color: '0072B2',
        description: 'Automated daily triage digest across public OpenScienceInfra repos',
      },
    });
  } catch {
    // Label likely already exists
  }
  const created = await ghFetch(`https://api.github.com/repos/${targetRepo}/issues`, {
    token,
    method: 'POST',
    body: {
      title: TRACKING_ISSUE_TITLE,
      labels: [TRACKING_LABEL],
      body: 'Pinned thread for automated daily triage digests across public OpenScienceInfra repositories. Comments are posted only when an open PR, open issue, or failing `main` workflow needs attention.',
    },
  });
  return created.number;
}

async function main() {
  const configPath = process.env.OSI_REPOS_CONFIG || path.join(__dirname, 'repos.json');
  const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  const { owner, maintainer, repos } = config;
  const token = process.env.GITHUB_TOKEN || '';
  const targetRepo = process.env.GITHUB_REPOSITORY || '';
  const dryRun = process.argv.includes('--dry-run');
  const forceNotify = process.env.FORCE_NOTIFY === 'true';
  const nowMs = Date.now();

  const repoResults = await Promise.all(
    repos.map((repo) => fetchRepoOpenItems(owner, repo, token))
  );
  const rawPrs = repoResults.flatMap((r) => r.prs);
  const rawIssues = repoResults.flatMap((r) => r.issues);

  const enrichedPrs = [];
  for (const { repo, item } of rawPrs) {
    const ciFailed = await checkPrCiFailed(owner, repo, item.number, token);
    enrichedPrs.push({
      repo,
      number: item.number,
      title: item.title,
      author: item.user?.login || 'unknown',
      draft: Boolean(item.draft),
      updatedAt: item.updated_at,
      url: item.html_url,
      ciFailed,
    });
  }
  const actionablePrs = filterActionablePrs(enrichedPrs, nowMs);

  const enrichedIssues = [];
  for (const { repo, item } of rawIssues) {
    const lastCommentAuthor =
      item.comments > 0
        ? await getLastCommentAuthor(owner, repo, item.number, token)
        : null;
    enrichedIssues.push({
      repo,
      number: item.number,
      title: item.title,
      author: item.user?.login || 'unknown',
      commentCount: item.comments || 0,
      lastCommentAuthor,
      updatedAt: item.updated_at,
      url: item.html_url,
    });
  }
  const { needsReply, waitingOnAuthor } = classifyIssues(enrichedIssues, maintainer);

  const includeCi = config.includeCiFailures !== false;
  const ciResults = includeCi
    ? await Promise.all(repos.map((repo) => fetchRepoFailingCi(owner, repo, token, nowMs)))
    : [];
  const failingCi = ciResults.flat();

  let markdown = buildDigestMarkdown({
    maintainer,
    prs: actionablePrs,
    needsReplyIssues: needsReply,
    waitingIssues: waitingOnAuthor,
    failingCi,
    repoCount: repos.length,
    nowMs,
  });

  if (!markdown) {
    if (forceNotify) {
      const dateStr = new Date(nowMs).toISOString().slice(0, 10);
      markdown = `@${maintainer} — **OpenScienceInfra Triage Digest (${dateStr})**\n\nAll clear across all **${repos.length}** public OSI repos (0 open PRs, 0 open issues needing attention, 0 failing \`main\` workflows).\n`;
    } else {
      console.log(`All clear across ${repos.length} OSI repos — skipping notification.`);
      return;
    }
  }

  console.log(markdown);

  if (dryRun) {
    console.log('[dry-run] Skipping GitHub issue comment.');
    return;
  }

  if (!token || !targetRepo) {
    throw new Error('GITHUB_TOKEN and GITHUB_REPOSITORY are required outside --dry-run');
  }

  const issueNumber = await ensureTrackingIssue(targetRepo, token);
  const comment = await ghFetch(
    `https://api.github.com/repos/${targetRepo}/issues/${issueNumber}/comments`,
    {
      token,
      method: 'POST',
      body: { body: markdown },
    }
  );
  console.log(`Posted digest comment: ${comment.html_url}`);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
