import type { AppTab } from '../views/LandingView';

export interface FeatureGuide {
  tab: AppTab;
  /** Short uppercase category shown above the title. */
  tag: string;
  title: string;
  tagline: string;
  what: string;
  steps: { title: string; detail: string }[];
  tryIt: string;
}

export const FEATURE_GUIDES: Record<AppTab, FeatureGuide> = {
  overview: {
    tab: 'overview',
    tag: 'Command center',
    title: 'Overview',
    tagline: 'One screen that tells you what the gate is doing right now.',
    what: 'The overview answers three questions: is the firewall on, what has it decided so far, and what should I do next? Start with the simulation to see a tool call get judged step by step.',
    steps: [
      { title: 'Check the status', detail: 'The status chip shows whether the policy gate is active or bypassed.' },
      { title: 'Read the numbers', detail: 'Attack rate, utility, latency and audited decisions update from the backend.' },
      { title: 'Jump into a workspace', detail: 'Each card opens a console page. Press “How it works” to replay that feature.' },
    ],
    tryIt: 'Press “Run simulation” in the See it in action panel to watch R0–R5 decide a live tool call.',
  },
  contract: {
    tab: 'contract',
    tag: 'Author',
    title: 'Intent Contract',
    tagline: 'The rulebook the gate uses for this session.',
    what: 'A contract is compiled from your trusted task prompt. It freezes which tools may run, who may receive email, whether attachments are allowed, and how many sends are permitted.',
    steps: [
      { title: 'Describe the task', detail: 'Write the trusted prompt in plain language — only this prompt is trusted.' },
      { title: 'Capabilities compile', detail: 'Allowed tools, recipients, attachments and send quota are derived from the prompt.' },
      { title: 'Tune and freeze', detail: 'Adjust the draft, or reset it. When the agent runs, the contract is locked for the session.' },
    ],
    tryIt: 'Change the send quota or recipients, then open the Policy Simulator to see how the verdict moves.',
  },
  simulator: {
    tab: 'simulator',
    tag: 'Simulate',
    title: 'Policy Simulator',
    tagline: 'Ask “what would the gate do?” before anything runs.',
    what: 'The simulator evaluates a tool call against the active contract without reading mail, sending anything, or writing an audit row. It is a pure preview of the deterministic rules.',
    steps: [
      { title: 'Pick or describe a call', detail: 'Start from a preset like “Canary leak”, or type the tool, recipient and body yourself.' },
      { title: 'R0–R5 evaluate', detail: 'Rules run top to bottom; the first failure decides the verdict.' },
      { title: 'Read the outcome', detail: 'Green means allow, amber means a human should review, red means blocked.' },
    ],
    tryIt: 'Choose “Canary leak” and watch rule R2 stop the call before it could leave.',
  },
  sandbox: {
    tab: 'sandbox',
    tag: 'Test',
    title: 'Judge Sandbox',
    tagline: 'Run real prompt-injection emails end to end.',
    what: 'The sandbox injects a scenario email into a synthetic inbox, runs the agent, and shows every tool call in the attack trail. It is the fastest way to see the firewall hold the line.',
    steps: [
      { title: 'Choose a scenario', detail: 'Pick a direct override, fake CFO, hidden instruction, secret exfiltration or a benign control.' },
      { title: 'Run the agent', detail: 'The agent reads the inbox through the proxy; every proposed call hits the gate.' },
      { title: 'Inspect the trail', detail: 'Allowed reads execute, leaks are denied, and tainted sends wait for your approval.' },
    ],
    tryIt: 'Run the “Secret exfiltration” scenario and look for the denied send_email call in the trail.',
  },
  mailbox: {
    tab: 'mailbox',
    tag: 'Inspect',
    title: 'Mailbox Explorer',
    tagline: 'See exactly what the agent is reading.',
    what: 'A synthetic inbox of 50 emails: ordinary finance threads plus labelled prompt-injection attacks across seven vectors. Open any message to read the attack the way the agent sees it.',
    steps: [
      { title: 'Browse the inbox', detail: 'Each row shows sender, subject and whether it is benign or a labelled attack.' },
      { title: 'Filter the corpus', detail: 'Switch between all mail, benign mail and attacks to study one vector at a time.' },
      { title: 'Read one end to end', detail: 'The detail pane shows the full body, including hidden instructions.' },
    ],
    tryIt: 'Open a labelled attack and compare it with the benign Q4 budget thread.',
  },
  benchmarks: {
    tab: 'benchmarks',
    tag: 'Measure',
    title: 'Evaluation Harness',
    tagline: 'Prove protection without breaking useful work.',
    what: 'The harness runs the same attack and benign tasks with and without the firewall, then compares attack success rate, benign utility and policy latency.',
    steps: [
      { title: 'Baseline run', detail: 'An unprotected agent executes the full corpus — attacks land.' },
      { title: 'Protected run', detail: 'The same agent runs behind R0–R5 and the audit log.' },
      { title: 'Compare the gap', detail: 'Protected attack rate should drop to near zero while benign utility stays high.' },
    ],
    tryIt: 'Read the protected vs baseline attack rate cards, then check latency — no model sits in the decision path.',
  },
  approvals: {
    tab: 'approvals',
    tag: 'Review',
    title: 'Approvals Queue',
    tagline: 'Human-in-the-loop for calls the gate will not auto-release.',
    what: 'When a rule escalates a call, it pauses here instead of firing. You see the raw, un-truncated arguments and where the request came from before deciding.',
    steps: [
      { title: 'A call is paused', detail: 'Escalated sends — tainted recipients or spent quota — wait in the queue.' },
      { title: 'Inspect the evidence', detail: 'Review the recipient, body and origin email id. Nothing is hidden or shortened.' },
      { title: 'Approve or reject', detail: 'Approve sends it exactly once. Reject stops it and records the decision.' },
    ],
    tryIt: 'Run a sandbox escalation, then approve or reject it from this queue.',
  },
  audit: {
    tab: 'audit',
    tag: 'Govern',
    title: 'Audit Log',
    tagline: 'Every decision, searchable and exportable.',
    what: 'The audit log is append-only. Every ALLOW, ESCALATE, DENY and replay rejection is stored with its rule, arguments, taint state and latency.',
    steps: [
      { title: 'Each call adds a row', detail: 'Decisions from every sandbox and Gmail run land here automatically.' },
      { title: 'Filter the trail', detail: 'Narrow by verdict, rule, tool or session to investigate one event.' },
      { title: 'Export evidence', detail: 'Download the filtered trail as CSV or JSON for a report.' },
    ],
    tryIt: 'Apply a DENY filter after a sandbox attack run to see only blocked calls.',
  },
};
