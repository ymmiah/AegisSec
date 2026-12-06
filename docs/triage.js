(() => {
  'use strict';
  const $ = id => document.getElementById(id);
  const fileInput = $('report-file');
  const view = $('report-view');
  const importStatus = $('import-status');
  const limit = 15 * 1024 * 1024;
  const pageSize = 25;
  const ranks = ['P0', 'P1', 'P2', 'P3', 'P4', 'Unassessed'];
  const priority = value => ranks.includes(value) ? value : 'Unassessed';
  const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
  const strings = values => Array.isArray(values) ? values.filter(value => typeof value === 'string') : [];
  const text = value => typeof value === 'string' ? value : '';
  const element = (tag, value) => {
    const result = document.createElement(tag);
    if (value !== undefined) result.textContent = value;
    return result;
  };
  let report = null;
  let visible = [];
  let shown = 0;
  let importId = 0;

  function parseReport(raw) {
    const data = JSON.parse(raw);
    if (!record(data) || data.engine !== 'AegisSec Vulnerability Intelligence'
        || data.schema_version !== '1.0' || !Array.isArray(data.findings)
        || !Array.isArray(data.fix_plan)
        || !Number.isInteger(data.finding_count) || data.finding_count !== data.findings.length) {
      throw new Error('Choose an AegisSec v1.0 vulnerability report generated with --format json.');
    }
    const findings = new Map();
    const items = new Map();
    for (const row of data.fix_plan) {
      if (!record(row) || !Number.isInteger(row.step) || row.step < 1 || items.has(row.step)
          || !text(row.component) || !text(row.current_version)
          || !text(row.action) || !Array.isArray(row.clears) || !Array.isArray(row.unresolved)
          || !Array.isArray(row.known_exploited)) {
        throw new Error('The fix plan is incomplete or malformed. Regenerate the report.');
      }
      items.set(row.step, row);
    }
    for (const f of data.findings) {
      const step = f?.remediation?.plan_step;
      const action = items.get(step);
      if (!record(f) || !text(f.id) || !action || f.component?.name !== action.component
          || String(f.component?.version) !== action.current_version
          || text(f.component?.path) !== text(action.path)) {
        throw new Error('A finding could not be matched to its fix-plan action. Regenerate the report.');
      }
      if (!findings.has(step)) findings.set(step, []);
      findings.get(step).push(f);
    }
    for (const row of items.values()) {
      const evidence = findings.get(row.step) || [];
      const fixable = evidence.filter(f => text(f.remediation.recommended_version)).map(f => f.id).sort();
      const unresolved = evidence.filter(f => !text(f.remediation.recommended_version)).map(f => f.id).sort();
      const exploited = evidence.filter(f => f.intelligence?.cisa_kev === true).map(f => f.id).sort();
      const matches = (expected, supplied) => JSON.stringify(expected) === JSON.stringify([...supplied].sort());
      if (!evidence.length || row.finding_count !== evidence.length
          || !matches(fixable, row.clears) || !matches(unresolved, row.unresolved)
          || !matches(exploited, row.known_exploited)) {
        throw new Error('The fix plan and its evidence disagree. Regenerate the report before using it.');
      }
    }
    return { data, findings, actions: [...items.values()].sort((a, b) => a.step - b.step) };
  }

  function appendList(container, entries) {
    container.replaceChildren();
    for (const entry of entries) container.append(element('li', entry));
  }

  function resetFilters() {
    $('triage-query').value = '';
    $('triage-priority').value = '';
    $('triage-kev').checked = false;
    $('triage-unresolved').checked = false;
  }

  function showReport() {
    const { data, actions } = report;
    $('report-date').textContent = 'Scan time: ' + (text(data.generated_at) || 'Not recorded');
    $('report-source').textContent = report.source ? 'GitHub Actions run: ' + report.source : '';
    const warnings = strings(data.warnings);
    const warningsPanel = $('scan-warnings');
    warningsPanel.hidden = !warnings.length;
    warningsPanel.open = Boolean(warnings.length);
    appendList(warningsPanel.querySelector('ul'), warnings);
    const baseline = record(data.baseline) ? data.baseline : null;
    const baselinePanel = $('scan-baseline');
    baselinePanel.hidden = !baseline;
    baselinePanel.open = false;
    if (baseline) {
      const count = value => Number.isInteger(value) && value >= 0 ? String(value) : 'unknown';
      baselinePanel.querySelector('p').textContent = count(baseline.new_count) + ' new; '
        + count(baseline.resolved_count) + ' no longer seen. Confirm scan coverage before closing a ticket.';
      appendList(baselinePanel.querySelector('ul'), (Array.isArray(baseline.resolved) ? baseline.resolved : [])
        .filter(record).map(item => [item.component, item.previous_version, item.id].map(text).filter(Boolean).join(' · ')));
    } else {
      baselinePanel.querySelector('p').textContent = '';
      baselinePanel.querySelector('ul').replaceChildren();
    }
    showDashboard();
    resetFilters();
    view.hidden = false;
    refresh();
  }

  const dashPriorityNames = {
    P0: 'Urgent', P1: 'High', P2: 'Elevated', P3: 'Lower', P4: 'Lowest', Unassessed: 'Not assessed'
  };
  let dashboardFirstAction = null;

  function resetViewAndOpen(row) {
    resetFilters();
    refresh();
    const position = visible.indexOf(row);
    if (position >= shown) {
      visible = [row, ...visible.filter(action => action !== row)];
      shown = 0;
      $('fix-queue').replaceChildren();
      more();
    }
    const summary = $('fix-queue').querySelector('[data-step="' + row.step + '"] summary');
    if (summary) {
      summary.parentElement.open = true;
      summary.focus();
      summary.scrollIntoView({ block: 'center' });
    }
  }

  function showDashboard() {
    const { data, actions, demo } = report;
    $('dash-mode').textContent = demo ? 'Fictional demo' : 'Local report';
    $('dash-mode').classList.toggle('dash-mode-demo', Boolean(demo));
    const count = [
      ['findings', data.findings.length, 'Advisory matches'],
      ['fix-plan actions', actions.length, 'Grouped dependency actions'],
      ['known-exploited findings', data.findings.filter(f => f.intelligence?.cisa_kev === true).length, 'Reported exploitation in the wild'],
      ['findings without a fix', actions.reduce((sum, row) => sum + row.unresolved.length, 0), 'Track mitigations and vendor updates']
    ];
    $('summary-counts').replaceChildren(...count.map(([label, total, detail]) => {
      const tile = element('div');
      tile.className = 'dash-tile';
      const title = element('p');
      title.append(element('strong', String(total)), document.createTextNode(' ' + label));
      tile.append(title, element('p', detail));
      return tile;
    }));
    const byPriority = Object.fromEntries(ranks.map(rank => [rank, 0]));
    for (const action of actions) byPriority[priority(action.highest_priority)] += 1;
    const max = Math.max(1, ...Object.values(byPriority));
    $('priority-chart').replaceChildren(...ranks.map(rank => {
      const button = element('button');
      button.type = 'button';
      button.dataset.priority = rank;
      button.disabled = byPriority[rank] === 0;
      button.setAttribute('aria-label', 'Filter ' + rank + ': ' + byPriority[rank] + (byPriority[rank] === 1 ? ' fix action' : ' fix actions'));
      button.setAttribute('aria-pressed', 'false');
      const label = element('span', (rank === 'Unassessed' ? '' : rank + ' · ') + dashPriorityNames[rank]);
      const bar = element('progress');
      bar.max = max;
      bar.value = byPriority[rank];
      bar.setAttribute('aria-hidden', 'true');
      button.append(label, bar, element('strong', String(byPriority[rank])));
      button.addEventListener('click', () => {
        resetFilters();
        $('triage-priority').value = button.getAttribute('aria-pressed') === 'true' ? '' : rank;
        refresh();
        $('queue-list-title').focus();
      });
      return button;
    }));
    const first = actions.reduce((best, row) => !best
      || ranks.indexOf(priority(row.highest_priority)) < ranks.indexOf(priority(best.highest_priority)) ? row : best, null);
    dashboardFirstAction = first;
    $('dash-next-action').textContent = first ? priority(first.highest_priority) + ' · ' + first.action
      : 'No findings were reported. Check what the scan covered before making a release decision.';
    $('dash-open-action').hidden = !first;
    const warnings = strings(data.warnings).length;
    const scope = Number.isInteger(data.component_count) && data.component_count >= 0
      ? data.component_count + ' components reported' : 'Component coverage not recorded';
    $('dash-coverage').textContent = demo ? 'Fictional example. No project was scanned.'
      : scope + ' · ' + (warnings ? warnings + ' scan warning' + (warnings === 1 ? '' : 's') + ' below' : 'No scan warnings reported')
        + '. This is not a release approval.';
  }

  $('dash-open-action').addEventListener('click', () => {
    if (dashboardFirstAction) resetViewAndOpen(dashboardFirstAction);
  });

  function describeFinding(finding) {
    const assessment = finding.assessment;
    const parts = [finding.id, priority(assessment?.priority)];
    if (Number.isFinite(assessment?.score)) parts.push('Score: ' + assessment.score);
    if (text(assessment?.confidence)) parts.push('Confidence: ' + assessment.confidence);
    if (finding.status === 'new' || finding.status === 'existing') parts.push(finding.status);
    const reasons = strings(assessment?.reasons);
    return parts.join(' · ') + (reasons.length ? ' — ' + reasons.join('; ') : '');
  }

  function card(row) {
    const li = element('li');
    li.dataset.step = String(row.step);
    const details = element('details');
    const badges = [priority(row.highest_priority), row.component, row.current_version];
    if (row.known_exploited.length) badges.push('Known exploited');
    if (row.unresolved.length) badges.push(row.unresolved.length + ' without a fix');
    details.append(element('summary', badges.join(' · ')), element('p', row.action));
    const meta = element('dl');
    const fields = [
      ['Target', text(row.upgrade_to) || 'No published upgrade'],
      ['Owner', text(row.owner) || 'Unassigned'],
      ['Deadline', text(row.due_by) || 'Not set'],
      ['Path', text(row.path) || 'Not reported'],
      ['Expected to clear', row.clears.join(', ') || 'None'],
      ['Stays open', row.unresolved.join(', ') || 'None']
    ];
    for (const [label, value] of fields) meta.append(element('dt', label), element('dd', value));
    details.append(meta);
    const notes = strings(row.notes);
    if (notes.length) details.append(element('p', notes.join(' · ')));
    details.append(element('h3', 'Why this was prioritised'));
    const evidence = element('ul');
    for (const finding of report.findings.get(row.step)) {
      evidence.append(element('li', describeFinding(finding)));
    }
    details.append(evidence);
    const draft = element('button', 'Draft GitHub issue');
    draft.type = 'button';
    draft.className = 'button button-ghost draft-issue-button';
    draft.addEventListener('click', () => openIssueDraft(row));
    details.append(draft);
    li.append(details);
    return li;
  }

  function more() {
    const next = visible.slice(shown, shown + pageSize);
    for (const action of next) $('fix-queue').append(card(action));
    shown += next.length;
    $('more-actions').hidden = shown >= visible.length;
    $('queue-status').textContent = report.actions.length === 0
      ? 'This report contains no findings. Check what the scan covered; this does not certify the project is safe.'
      : shown + ' shown of ' + visible.length + ' matching actions (' + report.actions.length + ' total).';
  }

  function refresh() {
    if (!report) return;
    const query = $('triage-query').value.trim().toLowerCase();
    const selected = $('triage-priority').value;
    for (const button of $('priority-chart').querySelectorAll('button')) {
      button.setAttribute('aria-pressed', String(button.dataset.priority === selected
        && !query && !$('triage-kev').checked && !$('triage-unresolved').checked));
    }
    visible = report.actions.filter(row =>
      (!selected || priority(row.highest_priority) === selected)
      && (!$('triage-kev').checked || row.known_exploited.length)
      && (!$('triage-unresolved').checked || row.unresolved.length)
      && (!query || [row.component, row.owner, row.path, ...row.clears, ...row.unresolved]
        .map(text).join(' ').toLowerCase().includes(query)));
    $('fix-queue').replaceChildren();
    $('export-queue').disabled = !visible.length;
    shown = 0;
    more();
  }

  function clearReport() {
    importId += 1;
    closeIssueDraft();
    report = null;
    dashboardFirstAction = null;
    $('dash-open-action').hidden = true;
    $('dash-mode').classList.remove('dash-mode-demo');
    visible = [];
    shown = 0;
    view.hidden = true;
    for (const id of ['report-date', 'report-source', 'summary-counts', 'dash-mode', 'priority-chart', 'dash-next-action', 'dash-coverage', 'queue-status', 'fix-queue', 'scan-warnings', 'scan-baseline']) {
      const node = $(id);
      if (node.tagName === 'DETAILS') {
        node.hidden = true;
        const paragraph = node.querySelector('p');
        if (paragraph) paragraph.textContent = '';
        node.querySelector('ul').replaceChildren();
      } else node.replaceChildren();
    }
    resetFilters();
    clearComparison();
  }

  fileInput.addEventListener('change', async () => {
    clearReport();
    const request = importId;
    const file = fileInput.files[0];
    fileInput.value = '';
    if (!file) return;
    importStatus.textContent = 'Opening report in this tab…';
    try {
      if (file.size > limit) throw new Error('This report is over 15 MB. Export a smaller scan and try again.');
      const raw = await file.text();
      if (request !== importId) return;
      report = parseReport(raw);
      showReport();
      importStatus.textContent = 'Opened ' + file.name + '.';
    } catch (error) {
      if (request !== importId) return;
      clearReport();
      importStatus.textContent = error instanceof SyntaxError ? 'This file is not valid JSON.' : error.message;
    }
  });

  $('clear-report').addEventListener('click', () => {
    clearReport();
    importStatus.textContent = 'Report cleared.';
    fileInput.focus();
  });
  for (const id of ['triage-query', 'triage-priority', 'triage-kev', 'triage-unresolved']) {
    $(id).addEventListener(id === 'triage-query' ? 'input' : 'change', refresh);
  }
  $('more-actions').addEventListener('click', more);

  // Render report-supplied text literally, including in Markdown exports.
  const md = value => String(value).replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/[\\`*_{}\[\]()<>#!|~]/g, '\\$&');
  const issueDraft = $('issue-draft');
  const issueTitle = $('issue-title');
  const issueBody = $('issue-body');
  const issueStatus = $('issue-copy-status');
  const includeSource = $('include-issue-source');
  let draftSession = 0;
  let issueSource = '';

  const oneLine = value => text(value).replace(/[\u0000-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, ' ').trim();

  // Keep report text literal in the eventual Markdown, including @mentions and links.
  function literal(value) {
    const clean = oneLine(value);
    const longest = (clean.match(/`+/g) || []).reduce((max, run) => Math.max(max, run.length), 0);
    const fence = '`'.repeat(longest + 1);
    return fence + ' ' + clean + ' ' + fence;
  }

  function openIssueDraft(row) {
    draftSession += 1;
    const target = oneLine(row.upgrade_to);
    const hasUpgrade = Boolean(target && row.clears.length);
    issueTitle.value = (hasUpgrade ? 'Upgrade ' : 'Review ') + oneLine(row.component)
      + (hasUpgrade ? ' to ' + target : ' (no published fix)');
    const lines = [
      '## Recommended action', '',
      '- Package: ' + literal(row.component),
      '- Detected version: ' + literal(row.current_version),
      '- Priority: ' + priority(row.highest_priority),
      hasUpgrade ? '- Suggested upgrade: ' + literal(target) : '- No published fix was identified in this scan.',
      '- Suggested deadline: ' + (oneLine(row.due_by) ? literal(row.due_by) : 'Not set'),
      '',
      '## Why it matters', '',
      ...report.findings.get(row.step).map(finding => '- ' + literal(describeFinding(finding))),
      '',
      '- Expected to clear after upgrade: ' + (hasUpgrade ? row.clears.map(literal).join(', ') : 'None'),
      '- Still open without a published fix: ' + (row.unresolved.map(literal).join(', ') || 'None'),
      '- Scan time: ' + (oneLine(report.data.generated_at) ? literal(report.data.generated_at) : 'Not recorded'),
    ];
    if (strings(report.data.warnings).length) {
      lines.push('- Original report has scan warnings. Review coverage before acting.');
    }
    lines.push('', '## Verify before closing', '',
      hasUpgrade
        ? '- [ ] Check release notes and compatibility, update the dependency and lockfile, and run regression tests.'
        : '- [ ] Review exposure and document an approved mitigation, replacement or monitoring plan.',
      '- [ ] Rerun the scan with the same scope and confirm coverage against the original report.',
      hasUpgrade
        ? '- [ ] Confirm the expected advisories are no longer reported and track anything still open.'
        : '- [ ] Keep the findings open until remediation is verified; review again when a fix becomes available.');
    if (report.demo) lines.unshift('Fictional dashboard demo. No project was scanned.', '');
    issueBody.value = lines.join('\n');
    issueStatus.textContent = '';
    issueSource = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+\/actions\/runs\/[0-9]+$/.test(report.source)
      ? report.source : '';
    includeSource.hidden = !issueSource;
    issueDraft.showModal();
  }

  function closeIssueDraft() {
    draftSession += 1;
    if (issueDraft.open) issueDraft.close();
    issueTitle.value = '';
    issueBody.value = '';
    issueStatus.textContent = '';
    issueSource = '';
    includeSource.hidden = true;
  }

  async function copyIssueField(field, name) {
    const session = draftSession;
    const value = field.value;
    if (!value.trim()) {
      issueStatus.textContent = 'Enter an issue ' + name + ' first.';
      field.focus();
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      if (session === draftSession) issueStatus.textContent = 'Copied issue ' + name + '.';
    } catch {
      if (session !== draftSession) return;
      field.focus();
      field.select();
      issueStatus.textContent = 'Clipboard access was unavailable. Copy the selected ' + name + ' manually.';
    }
  }

  $('copy-issue-title').addEventListener('click', () => copyIssueField(issueTitle, 'title'));
  $('copy-issue-body').addEventListener('click', () => copyIssueField(issueBody, 'body'));
  $('close-issue-draft').addEventListener('click', closeIssueDraft);
  issueDraft.addEventListener('cancel', event => {
    event.preventDefault();
    closeIssueDraft();
  });
  includeSource.addEventListener('click', () => {
    if (!issueSource) return;
    issueBody.value = issueBody.value.trimEnd() + '\n\nSource: ' + issueSource;
    issueBody.focus();
    includeSource.hidden = true;
    issueStatus.textContent = 'Actions run link added to the draft.';
  });

  $('export-queue').addEventListener('click', () => {
    if (!report || !visible.length) return;
    const lines = ['# AegisSec dependency fix queue', '',
      'Scan time: ' + md(text(report.data.generated_at) || 'Unknown'),
      'Filtered actions: ' + visible.length + ' of ' + report.actions.length,
      'Review proposed upgrades before applying them. The report does not perform any fixes.', ''];
    if (report.demo) lines.push('Fictional dashboard demo. No project was scanned.');
    if (report.source) lines.push('Source run: ' + md(report.source));
    for (const warning of strings(report.data.warnings)) lines.push('- Scan warning: ' + md(warning));
    for (const row of visible) {
      lines.push('', '## ' + md(row.component) + ' (' + priority(row.highest_priority) + ')',
        '- Action: ' + md(row.action), '- Owner: ' + md(text(row.owner) || 'Unassigned'),
        '- Deadline: ' + md(text(row.due_by) || 'Not set'),
        '- Path: ' + md(text(row.path) || 'Not reported'),
        '- Expected to clear: ' + md(row.clears.join(', ') || 'None'),
        '- Stays open: ' + md(row.unresolved.join(', ') || 'None'),
        '- Known exploited: ' + md(row.known_exploited.join(', ') || 'None'),
        ...strings(row.notes).map(note => '- Note: ' + md(note)),
        ...report.findings.get(row.step).map(f => '- Evidence: ' + md(describeFinding(f))),
        '- Verify: review the proposed change, run regression tests and rescan the same scope.');
    }
    downloadMarkdown(lines, 'aegissec-fix-queue.md');
  });

  function downloadMarkdown(lines, filename) {
    const url = URL.createObjectURL(new Blob([lines.join('\n') + '\n'], { type: 'text/markdown;charset=utf-8' }));
    const link = element('a');
    link.href = url;
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const compareNames = {
    added: 'New in latest scan', kept: 'Still present', missing: 'Not seen in latest scan'
  };
  let earlier = null;
  let comparison = null;
  let compareId = 0;
  let compareShown = 0;

  function comparisonGroups(data) {
    const result = new Map();
    for (const f of data.findings) {
      const c = f.component;
      const identity = [text(c.ecosystem), text(c.name), text(c.path), f.id];
      const key = JSON.stringify(identity);
      if (!result.has(key)) result.set(key, { identity, versions: new Set(), priorities: new Set() });
      const group = result.get(key);
      group.versions.add(String(c.version));
      group.priorities.add(priority(f.assessment?.priority));
    }
    return result;
  }

  function scanChanges(before, now) {
    const a = comparisonGroups(before);
    const b = comparisonGroups(now);
    const changes = { added: [], kept: [], missing: [] };
    for (const [key, group] of b) {
      if (a.has(key)) changes.kept.push({ old: a.get(key), current: group });
      else changes.added.push({ current: group });
    }
    for (const [key, group] of a) {
      if (!b.has(key)) changes.missing.push({ old: group });
    }
    const warnings = [];
    if (text(before.discovery) !== text(now.discovery)) warnings.push('The discovery method changed between reports.');
    if (Number.isInteger(before.component_count) && Number.isInteger(now.component_count)
        && before.component_count !== now.component_count) {
      warnings.push('Components scanned changed: ' + before.component_count + ' → ' + now.component_count + '.');
    }
    for (const warning of strings(before.warnings)) warnings.push('Earlier scan: ' + warning);
    for (const warning of strings(now.warnings)) warnings.push('Latest scan: ' + warning);
    return { changes, warnings, dates: before.generated_at + ' → ' + now.generated_at };
  }

  function changeDescription(change) {
    const [ecosystem, pkg, path, advisory] = (change.current || change.old).identity;
    const versions = group => [...group.versions].sort().join(', ');
    const priorities = group => ranks.filter(rank => group.priorities.has(rank)).join(', ');
    const parts = [advisory, pkg, ecosystem, path].filter(Boolean);
    if (change.old) parts.push('Earlier: ' + versions(change.old) + ' (' + priorities(change.old) + ')');
    if (change.current) parts.push('Latest: ' + versions(change.current) + ' (' + priorities(change.current) + ')');
    return parts.join(' · ');
  }

  function showMoreChanges() {
    const group = comparison.changes[$('compare-filter').value];
    const next = group.slice(compareShown, compareShown + pageSize);
    for (const change of next) $('compare-list').append(element('li', changeDescription(change)));
    compareShown += next.length;
    $('compare-count').textContent = compareShown + ' shown of ' + group.length + ' finding groups.';
    $('compare-more').hidden = compareShown >= group.length;
  }

  function showComparison() {
    clearProof(true);
    const panel = $('compare-results');
    const permitted = earlier && report && $('compare-scope').checked;
    panel.hidden = !permitted;
    $('compare-list').replaceChildren();
    $('compare-counts').replaceChildren();
    $('compare-count').textContent = '';
    $('compare-dates').textContent = '';
    $('compare-warnings').replaceChildren();
    $('compare-warnings').hidden = true;
    if (!permitted) {
      comparison = null;
      return;
    }
    comparison = scanChanges(earlier.data, report.data);
    $('compare-dates').textContent = comparison.dates;
    appendList($('compare-warnings'), comparison.warnings);
    $('compare-warnings').hidden = !comparison.warnings.length;
    for (const [kind, label] of Object.entries(compareNames)) {
      $('compare-counts').append(element('span', comparison.changes[kind].length + ' · ' + label));
    }
    $('compare-filter').value = 'added';
    compareShown = 0;
    showMoreChanges();
  }

  function clearComparison() {
    compareId += 1;
    earlier = null;
    $('compare-file').value = '';
    $('compare-scope').checked = false;
    $('compare-scope').disabled = true;
    $('compare-status').textContent = '';
    $('compare-panel').open = false;
    showComparison();
  }

  function setEarlier(candidate, label) {
    const olderTime = Date.parse(candidate.data.generated_at);
    const latestTime = Date.parse(report.data.generated_at);
    if (!Number.isFinite(olderTime) || !Number.isFinite(latestTime) || olderTime >= latestTime) {
      throw new Error('The comparison report must have an earlier scan timestamp than the latest report.');
    }
    earlier = candidate;
    $('compare-scope').disabled = false;
    $('compare-status').textContent = 'Opened ' + label + '. Confirm the scan scope to compare.';
  }

  $('compare-file').addEventListener('change', async () => {
    const request = ++compareId;
    const file = $('compare-file').files[0];
    $('compare-file').value = '';
    earlier = null;
    $('compare-scope').checked = false;
    $('compare-scope').disabled = true;
    showComparison();
    if (!file || !report) return;
    $('compare-status').textContent = 'Opening earlier report in this tab…';
    try {
      if (file.size > limit) throw new Error('This report is over 15 MB.');
      const raw = await file.text();
      if (request !== compareId) return;
      const candidate = parseReport(raw);
      setEarlier(candidate, file.name);
    } catch (error) {
      if (request !== compareId) return;
      $('compare-status').textContent = error instanceof SyntaxError ? 'This file is not valid JSON.' : error.message;
    }
  });

  $('compare-scope').addEventListener('change', showComparison);
  $('compare-filter').addEventListener('change', () => {
    $('compare-list').replaceChildren();
    compareShown = 0;
    showMoreChanges();
  });
  $('compare-more').addEventListener('click', showMoreChanges);
  $('compare-export').addEventListener('click', () => {
    if (!comparison) return;
    const lines = ['# AegisSec scan comparison', '', 'Scan times: ' + md(comparison.dates),
      'Scope comparability was declared by the reviewer, not independently verified.',
      'Not seen is not proof of remediation. Verify coverage and rescan before closing.', ''];
    if (report.demo) lines.push('Latest report uses fictional dashboard demo data.');
    if (report.source) lines.push('Latest GitHub Actions run: ' + md(report.source));
    if (earlier.source) lines.push('Earlier GitHub Actions run: ' + md(earlier.source));
    for (const warning of comparison.warnings) lines.push('- Coverage warning: ' + md(warning));
    for (const [kind, label] of Object.entries(compareNames)) {
      const entries = comparison.changes[kind];
      lines.push('', '## ' + label + ' (' + entries.length + ')');
      for (const change of entries) lines.push('- ' + md(changeDescription(change)));
    }
    downloadMarkdown(lines, 'aegissec-scan-comparison.md');
  });

  const proofLabels = {
    verified: 'Verified in supplied evidence',
    open: 'Still open',
    unknown: 'Not enough evidence'
  };
  let proof = null;
  let proofShown = 0;

  function clearProof(reset = false) {
    proof = null;
    proofShown = 0;
    $('proof-results').hidden = true;
    $('proof-more').hidden = true;
    $('proof-counts').replaceChildren();
    $('proof-list').replaceChildren();
    $('proof-status').textContent = '';
    if (reset) {
      $('proof-build').value = '';
      $('proof-test').value = '';
      $('proof-confirm').checked = false;
      $('proof-panel').open = false;
    }
  }

  const packageKey = c => JSON.stringify([text(c.ecosystem), text(c.name)]);
  const advisoryIds = f => [...new Set([f.id, ...Object.values(record(f.identifiers) ? f.identifiers : {})
    .flatMap(strings)].map(value => value.trim().toUpperCase()).filter(Boolean))];

  function queriedInventory(data) {
    const evidence = data.inventory_evidence;
    if (!record(evidence) || evidence.method !== 'osv-querybatch' || evidence.version !== 1
        || !Array.isArray(evidence.components) || !evidence.components.length
        || evidence.components.length !== data.component_count || data.sources?.osv !== true
        || text(data.discovery)) return null;
    const packages = new Map();
    for (const component of evidence.components) {
      if (!record(component) || !oneLine(component.name) || !oneLine(component.version)
          || !Number.isInteger(component.advisory_count) || component.advisory_count < 0
          || !(component.ecosystem == null || typeof component.ecosystem === 'string')
          || !(component.path == null || typeof component.path === 'string')
          || !(component.purl == null || typeof component.purl === 'string')) return null;
      const key = packageKey(component);
      if (!packages.has(key)) packages.set(key, []);
      packages.get(key).push(component);
    }
    return packages;
  }

  // Match the package URL (including qualifiers) independently of the version.
  // Reject conflicting embedded versions rather than trusting a display label.
  function queryIdentity(component) {
    const purl = text(component.purl);
    if (!purl) return JSON.stringify(['name', packageKey(component)]);
    const match = /^(pkg:[^?#]+?)(?:@([^/?#]+))?([?#].*)?$/.exec(purl);
    if (!match || (match[2] && decodeURIComponent(match[2]) !== component.version)) return null;
    return JSON.stringify(['purl', match[1], match[3] || '']);
  }

  function buildProof() {
    if (!comparison || !earlier || !report) return;
    clearProof();
    const build = oneLine($('proof-build').value);
    const tests = oneLine($('proof-test').value);
    const reviewed = $('proof-confirm').checked && Boolean(build && tests);
    const before = queriedInventory(earlier.data);
    const after = queriedInventory(report.data);
    const stillReported = new Set();
    for (const finding of report.data.findings) {
      for (const id of advisoryIds(finding)) {
        stillReported.add(JSON.stringify([packageKey(finding.component), id]));
      }
    }
    const entries = earlier.data.findings.map(finding => {
      const c = finding.component;
      const key = packageKey(c);
      const expected = text(finding.remediation.recommended_version);
      const entry = { label: [finding.id, c.name, c.ecosystem, text(c.path), c.version].filter(Boolean).join(' · '),
        status: 'unknown', reason: '' };
      function result(status, reason) {
        return { ...entry, status, reason };
      }
      if (advisoryIds(finding).some(id => stillReported.has(JSON.stringify([key, id])))) {
        return result('open', 'The latest scan still reports this advisory or an alias for this package.');
      }
      if (!expected || expected === c.version) {
        return result('unknown', 'The earlier scan did not record a distinct recommended upgrade.');
      }
      if (!before || !after || !oneLine(c.ecosystem)) {
        return result('unknown', 'Comparable queried-inventory evidence is missing.');
      }
      if (comparison.warnings.length) {
        return result('unknown', 'The scan comparison flagged coverage changes or warnings.');
      }
      const oldRows = before.get(key) || [];
      const newRows = after.get(key) || [];
      let identity;
      let matchingOld;
      let matchingNew;
      let otherVersion;
      try {
        identity = queryIdentity(c);
        matchingOld = oldRows.some(row => row.advisory_count > 0 && row.version === c.version && text(row.path) === text(c.path)
          && queryIdentity(row) === identity);
        matchingNew = newRows.some(row => row.version === expected && text(row.path) === text(c.path)
          && queryIdentity(row) === identity);
        otherVersion = newRows.some(row => row.version !== expected || queryIdentity(row) !== identity);
      } catch {
        return result('unknown', 'Package URL evidence could not be matched.');
      }
      if (!identity || !matchingOld || !matchingNew || otherVersion) {
        return result('unknown', 'The exact old and recommended versions were not confirmed at the same dependency location, or another version remains.');
      }
      if (newRows.some(row => row.advisory_count > 0)) {
        return result('unknown', 'The upgraded package still has advisory results; review them before closing this finding.');
      }
      if (!reviewed) return result('unknown', 'Add the build and passing test references and confirm the evidence.');
      return result('verified', 'The earlier version and exact upgrade ' + expected
        + ' were queried; the advisory is no longer reported and the reviewer confirmed matching build tests.');
    });
    const counts = { verified: 0, open: 0, unknown: 0 };
    for (const entry of entries) counts[entry.status] += 1;
    proof = { build, tests, reviewed, entries, counts };
    $('proof-status').textContent = entries.length + ' earlier findings reviewed. This does not certify the build is secure.';
    $('proof-counts').replaceChildren(...Object.entries(counts)
      .map(([status, count]) => element('span', count + ' · ' + proofLabels[status])));
    $('proof-results').hidden = false;
    showMoreProof();
  }

  function showMoreProof() {
    if (!proof) return;
    const next = proof.entries.slice(proofShown, proofShown + pageSize);
    for (const entry of next) {
      $('proof-list').append(element('li', proofLabels[entry.status] + ' · ' + entry.label + ': ' + entry.reason));
    }
    proofShown += next.length;
    $('proof-more').hidden = proofShown >= proof.entries.length;
  }

  for (const id of ['proof-build', 'proof-test']) {
    $(id).addEventListener('input', () => {
      $('proof-confirm').checked = false;
      clearProof();
    });
  }
  $('proof-confirm').addEventListener('change', () => clearProof());
  $('proof-generate').addEventListener('click', buildProof);
  $('proof-more').addEventListener('click', showMoreProof);
  $('proof-export').addEventListener('click', () => {
    if (!proof || !comparison || !earlier || !report) return;
    const lines = ['# AegisSec proof-of-fix report', '',
      '- Scan times: ' + literal(comparison.dates),
      '- Latest build reference (reviewer supplied): ' + (proof.build ? literal(proof.build) : 'Not supplied'),
      '- Passing regression tests (reviewer supplied): ' + (proof.tests ? literal(proof.tests) : 'Not supplied'),
      '- Build and coverage reviewed: ' + (proof.reviewed ? 'Attested by reviewer' : 'Not confirmed'),
      '- New finding groups not assessed here: ' + comparison.changes.added.length,
      ''];
    if (report.demo) lines.push('- Latest report uses fictional dashboard demo data.');
    if (earlier.source) lines.push('- Earlier GitHub Actions run: ' + literal(earlier.source));
    if (report.source) lines.push('- Latest GitHub Actions run: ' + literal(report.source));
    for (const warning of comparison.warnings) lines.push('- Coverage warning: ' + literal(warning));
    lines.push('', 'Verification is limited to supplied evidence. This is not a security certification.', '');
    for (const [status, count] of Object.entries(proof.counts)) {
      lines.push('## ' + proofLabels[status] + ' (' + count + ')', '');
      for (const entry of proof.entries) {
        if (entry.status === status) lines.push('- ' + literal(entry.label) + ': ' + literal(entry.reason));
      }
      lines.push('');
    }
    downloadMarkdown(lines, 'aegissec-proof-of-fix.md');
  });

  $('open-dashboard-demo').disabled = false;
  $('open-dashboard-demo').addEventListener('click', () => {
    clearReport();
    try {
      report = parseReport($('dashboard-demo-data').content.textContent);
      report.demo = true;
      showReport();
      importStatus.textContent = 'Opened a fictional dashboard. No project was scanned.';
      $('queue-title').focus();
    } catch {
      clearReport();
      importStatus.textContent = 'Could not open the dashboard sample.';
    }
  });

  fileInput.disabled = false;
  const imported = $('github-actions-import');
  if (imported) {
    const raw = imported.textContent;
    imported.remove();
    let supplied;
    try {
      supplied = JSON.parse(raw);
      report = parseReport(JSON.stringify(supplied.current.report));
      report.source = text(supplied.current.source);
      showReport();
      importStatus.textContent = 'Imported the latest report from GitHub Actions.';
    } catch (error) {
      clearReport();
      importStatus.textContent = 'Could not import the GitHub Actions report: ' + error.message;
    }
    if (report && supplied?.earlier) {
      $('compare-panel').open = true;
      try {
        const candidate = parseReport(JSON.stringify(supplied.earlier.report));
        candidate.source = text(supplied.earlier.source);
        setEarlier(candidate, candidate.source || 'the earlier GitHub Actions report');
      } catch (error) {
        $('compare-status').textContent = 'Could not import the earlier report: ' + error.message;
      }
    }
  }
})();
