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
  const normalized = String(raw ?? '')
    .replace(/[\r\n\t\v\f\u0085\u2028\u2029]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .trim();
  const truncated =
    normalized.length > maxLen ? `${normalized.slice(0, maxLen - 1)}…` : normalized;
  return truncated
    .replace(/@(?=[a-zA-Z0-9_-])/g, '@\u200b')
    .replace(/\\/g, '&#92;')
    .replace(/[|`<>[\]()!]/g, (ch) => {
      switch (ch) {
        case '|':
          return '&#124;';
        case '`':
          return '&#96;';
        case '<':
          return '&lt;';
        case '>':
          return '&gt;';
        case '[':
          return '&#91;';
        case ']':
          return '&#93;';
        case '(':
          return '&#40;';
        case ')':
          return '&#41;';
        case '!':
          return '&#33;';
        default:
          return ch;
      }
    });
}

export function sanitizeCodeSpan(raw, maxLen = 32) {
  const cleaned = String(raw ?? '')
    .replace(/[\r\n\t\v\f\u0085\u2028\u2029`]+/g, ' ')
    .replace(/[\x00-\x1f\x7f|<>[\]\\]/g, '')
    .trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 1)}…` : cleaned;
}

export function safeGitHubUrl(raw) {
  const s = String(raw ?? '').trim();
  return /^https:\/\/github\.com\/[^\s<>()"']+$/i.test(s) ? s : null;
}

function formatLink(label, url) {
  const safe = safeGitHubUrl(url);
  return safe ? `[${label}](${safe})` : label;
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
    const author = (issue.author || '').toLowerCase();
    const rawLast = (issue.lastCommentAuthor || '').toLowerCase();
    const lastActor = rawLast && !isBotLogin(rawLast) ? rawLast : author;
    if (author === maint && lastActor === maint) {
      needsReply.push({ ...issue, selfOpened: true });
    } else if (lastActor !== maint) {
      needsReply.push(issue);
    } else {
      waitingOnAuthor.push(issue);
    }
  }
  return { needsReply, waitingOnAuthor };
}

export function latestFailingWorkflows(runs, nowMs = Date.now(), { excludeWorkflowName = null } = {}) {
  const latestByWorkflow = new Map();
  const runTs = (r) => {
    for (const candidate of [r.run_started_at, r.updated_at, r.created_at]) {
      const parsed = Date.parse(candidate);
      if (Number.isFinite(parsed)) return { ts: parsed, iso: candidate };
    }
    return null;
  };
  for (const run of runs) {
    if (run.status !== 'completed') continue;
    if (excludeWorkflowName && run.name === excludeWorkflowName) continue;
    const timing = runTs(run);
    if (!timing) continue;
    const key = run.workflow_id ?? run.name;
    const prev = latestByWorkflow.get(key);
    if (!prev || timing.ts > prev.timing.ts) {
      latestByWorkflow.set(key, { run, timing });
    }
  }
  const failing = [];
  for (const { run, timing } of latestByWorkflow.values()) {
    if (['failure', 'timed_out', 'startup_failure'].includes(run.conclusion)) {
      failing.push({
        workflow: run.name || `workflow-${run.workflow_id}`,
        conclusion: run.conclusion,
        createdAt: timing.iso,
        url: run.html_url,
      });
    }
  }
  void nowMs;
  return failing;
}

export function buildDigestMarkdown({
  maintainer,
  prs,
  needsReplyIssues,
  waitingIssues,
  failingCi,
  checkErrors = [],
  repoCount,
  nowMs = Date.now(),
}) {
  const actionableCount =
    prs.length + needsReplyIssues.length + failingCi.length + checkErrors.length;
  if (actionableCount === 0) {
    return null;
  }

  const dateStr = new Date(nowMs).toISOString().slice(0, 10);
  const lines = [
    `@${maintainer} — **OpenScienceInfra Triage Digest (${dateStr})**`,
    '',
    `Checked **${repoCount}** public OSI repos: **${prs.length}** open PR(s), **${needsReplyIssues.length}** open issue(s) needing attention, **${failingCi.length}** failing \`main\` workflow(s).`,
    '',
    '> Note: PR and issue titles below originate from untrusted external submissions.',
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
        `| \`${sanitizeCodeSpan(pr.repo, 32)}\` | ${formatLink(`#${pr.number} ${sanitizeCell(pr.title)}`, pr.url)} | \`${sanitizeCodeSpan(pr.author, 32)}\` | ${formatAge(pr.updatedAt, nowMs)} | ${status} |`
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
        `| \`${sanitizeCodeSpan(issue.repo, 32)}\` | ${formatLink(`#${issue.number} ${sanitizeCell(issue.title)}`, issue.url)} | \`${sanitizeCodeSpan(actor, 32)}\` | ${formatAge(issue.updatedAt, nowMs)} | ${note} |`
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
        `| \`${sanitizeCodeSpan(ci.repo, 32)}\` | ${formatLink(sanitizeCell(ci.workflow), ci.url)} | \`${sanitizeCodeSpan(ci.conclusion, 24)}\` | ${formatAge(ci.createdAt, nowMs)} |`
      );
    }
    lines.push('');
  }

  if (checkErrors.length > 0) {
    lines.push('### API / Check Errors', '');
    for (const err of checkErrors) {
      lines.push(`- \`${sanitizeCodeSpan(err.repo, 32)}\` (${sanitizeCodeSpan(err.scope, 24)}): ${sanitizeCell(err.message, 140)}`);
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
        `- \`${sanitizeCodeSpan(issue.repo, 32)}\` ${formatLink(`#${issue.number} ${sanitizeCell(issue.title)}`, issue.url)} (updated ${formatAge(issue.updatedAt, nowMs)} ago)`
      );
    }
    lines.push('', '</details>', '');
  }

  return lines.join('\n').trim() + '\n';
}

function parseLinkNext(linkHeader) {
  if (!linkHeader) return null;
  for (const part of String(linkHeader).split(',')) {
    const m = part.match(/<([^>]+)>;\s*rel="next"/);
    if (m) return m[1];
  }
  return null;
}

async function ghFetchResponse(url, { token, allowAnonFallback = false, method = 'GET', body } = {}) {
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
  return { data: await res.json(), link: res.headers.get('link') };
}

async function ghFetch(url, opts = {}) {
  const { data } = await ghFetchResponse(url, opts);
  return data;
}

async function ghFetchAllPages(initialUrl, opts = {}, maxPages = 10) {
  const all = [];
  let nextUrl = initialUrl;
  let pages = 0;
  while (nextUrl && pages < maxPages) {
    const { data, link } = await ghFetchResponse(nextUrl, opts);
    if (!Array.isArray(data)) break;
    all.push(...data);
    nextUrl = parseLinkNext(link);
    pages += 1;
  }
  return all;
}

async function fetchRepoOpenItems(owner, repo, token, targetRepo = '') {
  const items = await ghFetchAllPages(
    `https://api.github.com/repos/${owner}/${repo}/issues?state=open&per_page=100`,
    { token, allowAnonFallback: true }
  );
  const fullRepo = `${owner}/${repo}`.toLowerCase();
  const isTargetRepo = targetRepo && fullRepo === targetRepo.toLowerCase();
  const prs = [];
  const issues = [];
  for (const item of items) {
    const labels = Array.isArray(item.labels) ? item.labels.map((l) => l?.name) : [];
    // Skip ONLY our own tracking issue inside targetRepo (never suppress by title across repos)
    if (isTargetRepo && !item.pull_request && labels.includes(TRACKING_LABEL)) {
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

async function getLastCommentAuthor(owner, repo, issueNumber, commentCount, token) {
  // Fetch the tail page directly so >100-comment issues always inspect the true latest comments.
  const tailPage = Math.max(1, Math.ceil((commentCount || 1) / 100));
  const comments = await ghFetch(
    `https://api.github.com/repos/${owner}/${repo}/issues/${issueNumber}/comments?per_page=100&page=${tailPage}`,
    { token, allowAnonFallback: true }
  );
  if (!Array.isArray(comments) || comments.length === 0) return null;
  for (let i = comments.length - 1; i >= 0; i -= 1) {
    const login = comments[i]?.user?.login ?? null;
    if (login && !isBotLogin(login)) return login;
  }
  return comments[comments.length - 1]?.user?.login ?? null;
}

async function checkPrCiFailed(owner, repo, prNumber, token) {
  const pr = await ghFetch(`https://api.github.com/repos/${owner}/${repo}/pulls/${prNumber}`, {
    token,
    allowAnonFallback: true,
  });
  const sha = pr?.head?.sha;
  if (!sha) return false;
  const checks = await ghFetch(
    `https://api.github.com/repos/${owner}/${repo}/commits/${sha}/check-runs?per_page=100`,
    { token, allowAnonFallback: true }
  );
  const runs = Array.isArray(checks.check_runs) ? checks.check_runs : [];
  if (runs.some((r) => ['failure', 'timed_out', 'action_required'].includes(r.conclusion))) {
    return true;
  }
  const combined = await ghFetch(
    `https://api.github.com/repos/${owner}/${repo}/commits/${sha}/status`,
    { token, allowAnonFallback: true }
  );
  return combined?.state === 'failure' || combined?.state === 'error';
}

async function fetchRepoFailingCi(owner, repo, token, nowMs, { targetRepo = '', currentWorkflow = '' } = {}) {
  const data = await ghFetch(
    `https://api.github.com/repos/${owner}/${repo}/actions/runs?branch=main&per_page=50`,
    { token, allowAnonFallback: true }
  );
  const runs = Array.isArray(data.workflow_runs) ? data.workflow_runs : [];
  const isTargetRepo = targetRepo && `${owner}/${repo}`.toLowerCase() === targetRepo.toLowerCase();
  const excludeWorkflowName = isTargetRepo && currentWorkflow ? currentWorkflow : null;
  return latestFailingWorkflows(runs, nowMs, { excludeWorkflowName }).map((f) => ({ repo, ...f }));
}

async function ensureTrackingIssue(targetRepo, token) {
  const existing = await ghFetch(
    `https://api.github.com/repos/${targetRepo}/issues?state=open&labels=${encodeURIComponent(TRACKING_LABEL)}&per_page=10`,
    { token }
  );
  const issue = Array.isArray(existing) ? existing.find((it) => !it.pull_request) : null;
  if (issue) {
    return issue.number;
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
  const readToken = process.env.OSI_TRIAGE_READ_TOKEN || token;
  const targetRepo = process.env.GITHUB_REPOSITORY || '';
  const currentWorkflow = process.env.GITHUB_WORKFLOW || '';
  const dryRun = process.argv.includes('--dry-run');
  const forceNotify = process.env.FORCE_NOTIFY === 'true';
  const nowMs = Date.now();
  const checkErrors = [];

  const settledRepos = await Promise.allSettled(
    repos.map((repo) => fetchRepoOpenItems(owner, repo, readToken, targetRepo))
  );
  const rawPrs = [];
  const rawIssues = [];
  settledRepos.forEach((res, idx) => {
    if (res.status === 'fulfilled') {
      rawPrs.push(...res.value.prs);
      rawIssues.push(...res.value.issues);
    } else {
      checkErrors.push({ repo: repos[idx], scope: 'issues', message: String(res.reason?.message || res.reason) });
    }
  });

  const enrichedPrs = [];
  for (const { repo, item } of rawPrs) {
    let ciFailed = false;
    try {
      ciFailed = await checkPrCiFailed(owner, repo, item.number, readToken);
    } catch (err) {
      checkErrors.push({ repo, scope: `pr#${item.number}-ci`, message: String(err?.message || err) });
    }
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
    let lastCommentAuthor = null;
    if (item.comments > 0) {
      try {
        lastCommentAuthor = await getLastCommentAuthor(owner, repo, item.number, item.comments, readToken);
      } catch (err) {
        checkErrors.push({ repo, scope: `issue#${item.number}`, message: String(err?.message || err) });
      }
    }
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
  const failingCi = [];
  if (includeCi) {
    const settledCi = await Promise.allSettled(
      repos.map((repo) =>
        fetchRepoFailingCi(owner, repo, readToken, nowMs, { targetRepo, currentWorkflow })
      )
    );
    settledCi.forEach((res, idx) => {
      if (res.status === 'fulfilled') {
        failingCi.push(...res.value);
      } else {
        checkErrors.push({ repo: repos[idx], scope: 'actions', message: String(res.reason?.message || res.reason) });
      }
    });
  }

  let markdown = buildDigestMarkdown({
    maintainer,
    prs: actionablePrs,
    needsReplyIssues: needsReply,
    waitingIssues: waitingOnAuthor,
    failingCi,
    checkErrors,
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
