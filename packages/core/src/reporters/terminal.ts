import { CheckResult, SuiteSummary } from '../types.js';

export interface TerminalReportOptions {
  detailed?: boolean;
}

const SEVERITY_ORDER: Record<string, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

function truncateCell(text: string, maxWidth: number): string {
  const singleLine = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (singleLine.length <= maxWidth) {
    return singleLine + ' '.repeat(maxWidth - singleLine.length);
  }
  return maxWidth > 1 ? `${singleLine.slice(0, maxWidth - 1)}…` : singleLine.slice(0, maxWidth);
}

function summarizeFix(res: CheckResult): string {
  if (res.fix?.summary) return res.fix.summary;
  if (res.fix?.applyCommand) return `Run ${res.fix.applyCommand}`;
  return 'Inspect schema or wrap with @toolveto/shield';
}

function renderFindingsTable(rows: CheckResult[]): string[] {
  const lines: string[] = [];
  const sorted = [...rows].sort((a, b) => {
    const statusDiff = (a.status === 'FAIL' ? 0 : 1) - (b.status === 'FAIL' ? 0 : 1);
    if (statusDiff !== 0) return statusDiff;
    const sevDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    if (sevDiff !== 0) return sevDiff;
    return a.tool.localeCompare(b.tool) || a.checkId.localeCompare(b.checkId);
  });

  const toolW = Math.min(24, Math.max(8, ...sorted.map((r) => r.tool.length)));
  const checkW = Math.min(18, Math.max(10, ...sorted.map((r) => r.checkId.length)));
  const sevW = 8;
  const issueW = 46;
  const fixW = 34;

  const border = `+${'-'.repeat(toolW + 2)}+${'-'.repeat(checkW + 2)}+${'-'.repeat(sevW + 2)}+${'-'.repeat(issueW + 2)}+${'-'.repeat(fixW + 2)}+`;
  lines.push(border);
  lines.push(
    `| ${truncateCell('TOOL', toolW)} | ${truncateCell('CHECK', checkW)} | ${truncateCell('SEVERITY', sevW)} | ${truncateCell('ISSUE', issueW)} | ${truncateCell('FIX', fixW)} |`
  );
  lines.push(border);

  for (const r of sorted) {
    const statusLabel = r.status === 'WARN' ? 'WARN' : r.severity;
    lines.push(
      `| ${truncateCell(r.tool, toolW)} | ${truncateCell(r.checkId, checkW)} | ${truncateCell(statusLabel, sevW)} | ${truncateCell(r.description, issueW)} | ${truncateCell(summarizeFix(r), fixW)} |`
    );
  }
  lines.push(border);
  return lines;
}

export function formatTerminalReport(summary: SuiteSummary, options: TerminalReportOptions = {}): string {
  const lines: string[] = [];
  const failedChecks = summary.results.filter((r) => r.status === 'FAIL');
  const warnedChecks = summary.results.filter((r) => r.status === 'WARN');

  lines.push('');
  lines.push(`🛡️  ToolVeto Check: ${summary.target}`);
  lines.push('');

  if (options.detailed) {
    if (failedChecks.length > 0) {
      lines.push('── FAILURES ────────────────────────────────────────────────────────────────────');
      for (const res of failedChecks) {
        const icon = res.severity === 'CRITICAL' ? '🔴' : '⚠️';
        lines.push(`${icon} [${res.dimension}] ${res.severity} FAIL — ${res.tool} (${res.checkId})`);
        lines.push(`   ${res.description}`);
        if (res.fix) {
          lines.push(`   Fix: ${res.fix.summary}`);
          for (const diff of res.fix.diffs) {
            lines.push(`   [${diff.language}]`);
            for (const diffLine of diff.code.split('\n')) {
              lines.push(`     ${diffLine}`);
            }
          }
          lines.push(`   Run: ${res.fix.applyCommand || 'npx toolveto fix --apply'}`);
        }
        lines.push('');
      }
    }
    if (warnedChecks.length > 0) {
      lines.push('── WARNINGS ────────────────────────────────────────────────────────────────────');
      for (const res of warnedChecks) {
        lines.push(`⚠️  [${res.dimension}] WARN — ${res.tool} (${res.checkId}): ${res.description}`);
      }
      lines.push('');
    }
  } else {
    const actionable = [...failedChecks, ...warnedChecks];
    if (actionable.length > 0) {
      lines.push(...renderFindingsTable(actionable));
      lines.push('');
    }
  }

  if (summary.dimensionalScores) {
    const dimSummary = Object.entries(summary.dimensionalScores)
      .map(([dim, s]) => `${dim}:${s.score}%`)
      .join(' · ');
    lines.push(`Dimensions: ${dimSummary}`);
  }

  const ignoredSegment = summary.ignored && summary.ignored > 0 ? ` · ${summary.ignored} ignored (.toolvetoignore)` : '';
  lines.push(
    `Checks: ${summary.passed} passed · ${summary.failed} failed · ${summary.warned} warnings${ignoredSegment} · 0 LLM calls · $0.00 · ${(summary.durationMs / 1000).toFixed(2)}s`
  );
  lines.push(`ToolVeto Score: ${summary.score}/100 [Tier: ${summary.tier}]`);

  if (summary.expiredIgnoreRules && summary.expiredIgnoreRules.length > 0) {
    lines.push('');
    lines.push(`⚠️  Expired .toolvetoignore rule(s) (no longer suppressing findings):`);
    for (const exp of summary.expiredIgnoreRules) {
      const selector = exp.tool ? `${exp.checkId}:${exp.tool}` : exp.checkId;
      lines.push(`   - ${selector} (expired ${exp.expires})`);
    }
  }

  if (summary.fatalVetoTriggered) {
    lines.push('');
    lines.push(`⛔ MERGE BLOCKED: FATAL VETO TRIGGERED [${summary.fatalVetoCode || 'CRITICAL_FAILURE'}]`);
    lines.push('   Fix: `npx toolveto fix --apply`, wrap with `@toolveto/shield`, or suppress false positives in `.toolvetoignore`.');
    if (!options.detailed) {
      lines.push('   Tip: Run with `--format detailed` to inspect inline remediation code diffs.');
    }
  } else {
    lines.push('');
    lines.push('✅ MERGE READY: All ToolVeto safety gates and invariant checks passed.');
  }

  lines.push('');
  return lines.join('\n');
}
