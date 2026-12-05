(() => {
  'use strict';
  const scenarios = [
    {
      title: 'Decide which dependency to fix first',
      summary: 'A fictional shop uses an outdated package. Decide what to do before its next release.',
      evidence: [
        'The production lockfile confirms an affected version.',
        'The component handles requests on a public route.',
        'A patched version exists and the team has a staging environment.'
      ],
      plan: [
        ['Decision', 'Prioritise the exposed dependency for the next reviewed patch.'],
        ['Next action', 'Ask the application owner to update the lockfile in a pull request.'],
        ['Verify', 'Run the regression tests and confirm the dependency inventory shows the patched version.']
      ]
    },
    {
      title: 'Triage a suspicious email',
      summary: 'A fictional finance inbox receives an unexpected invoice. Decide how to handle the report.',
      evidence: [
        'The sender domain differs from the supplier’s known domain.',
        'The billing team had not requested this invoice.',
        'No link click or attachment opening has been reported.'
      ],
      plan: [
        ['Decision', 'Treat the message as suspicious. Do not open the attachment.'],
        ['Next action', 'Preserve the original and ask the security team to verify the sender and review mail telemetry.'],
        ['Verify', 'Record whether other recipients received it and whether any interaction occurred.']
      ]
    },
    {
      title: 'Review an AI assistant before release',
      summary: 'A fictional support assistant can read tickets and draft replies. Check if it can do more than intended.',
      evidence: [
        'Ticket text comes from customers and is not a trusted instruction.',
        'The integration token can send replies, although the feature promises draft-only access.',
        'A staging account and synthetic tickets are available for validation.'
      ],
      plan: [
        ['Decision', 'Keep the release on hold until the integration cannot send replies.'],
        ['Next action', 'Ask the service owner to remove send permission and keep draft review separate.'],
        ['Verify', 'Use a synthetic ticket in staging and confirm the integration can draft but cannot send.']
      ]
    }
  ];
  const byId = id => document.getElementById(id);
  const group = byId('scenarios');
  const evidence = byId('evidence-list');
  const reveal = byId('show-plan');
  const panel = byId('sample-plan');
  const planDetails = byId('plan-details');
  let current = 0;
  const reviewed = scenarios.map(() => new Set());
  const visible = scenarios.map(() => false);

  const make = (tag, text) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    return element;
  };

  function updateProgress() {
    const total = scenarios[current].evidence.length;
    const done = reviewed[current].size;
    byId('evidence-progress').textContent = done === total
      ? 'All evidence reviewed. The sample plan is ready.'
      : done + ' of ' + total + ' evidence items reviewed. Review all to reveal the plan.';
    reveal.disabled = done !== total;
    if (done !== total) visible[current] = false;
    panel.hidden = !visible[current];
    reveal.setAttribute('aria-expanded', String(!panel.hidden));
  }

  function showScenario() {
    group.querySelectorAll('label').forEach((label, index) => {
      label.classList.toggle('selected', index === current);
    });
    const scenario = scenarios[current];
    byId('scenario-summary').textContent = scenario.summary;
    evidence.textContent = '';
    scenario.evidence.forEach((item, index) => {
      const li = make('li');
      const label = make('label');
      const check = make('input');
      check.type = 'checkbox';
      check.checked = reviewed[current].has(index);
      check.addEventListener('change', () => {
        if (check.checked) reviewed[current].add(index);
        else reviewed[current].delete(index);
        updateProgress();
      });
      label.append(check, make('span', item));
      li.append(label);
      evidence.append(li);
    });
    planDetails.textContent = '';
    scenario.plan.forEach(([name, value]) => planDetails.append(make('dt', name), make('dd', value)));
    updateProgress();
  }

  scenarios.forEach((scenario, index) => {
    const label = make('label');
    const radio = make('input');
    radio.type = 'radio';
    radio.name = 'practice-task';
    radio.checked = index === current;
    radio.addEventListener('change', () => {
      current = index;
      showScenario();
    });
    label.append(radio, make('span', scenario.title));
    group.append(label);
  });

  reveal.setAttribute('aria-controls', 'sample-plan');
  reveal.addEventListener('click', () => {
    visible[current] = true;
    updateProgress();
    byId('plan-heading').focus();
  });

  byId('download-plan').addEventListener('click', () => {
    const { title, evidence: items, plan } = scenarios[current];
    const contents = ['# AegisSec practice plan', '', 'Fictional example. Not a real finding.', '',
      '## ' + title, '', '### Evidence reviewed', ...items.map(item => '- ' + item),
      '', '### Plan', ...plan.map(([name, value]) => '- **' + name + ':** ' + value), ''].join('\n');
    const url = URL.createObjectURL(new Blob([contents], { type: 'text/markdown;charset=utf-8' }));
    const link = make('a');
    link.href = url;
    link.download = 'aegissec-practice-plan.md';
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });

  showScenario();
  byId('practice').hidden = false;
})();
