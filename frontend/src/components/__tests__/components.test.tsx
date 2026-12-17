import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import HitlModal from '../HitlModal';
import PassportChip from '../PassportChip';
import StatusBadge from '../StatusBadge';
import ContractView from '../../views/ContractView';
import LandingView from '../../views/LandingView';
import LoginView from '../../views/LoginView';
import SandboxView, { approvedAddresses, outsiders } from '../../views/SandboxView';
import { newIdempotencyKey } from '../../lib/idempotency';

describe('StatusBadge', () => {
  it('renders semantic decision label', () => {
    render(<StatusBadge decision="DENY" />);
    expect(screen.getByText('DENY')).toBeInTheDocument();
  });
});

describe('PassportChip', () => {
  it('renders Tainted with originEmailId when tainted', () => {
    render(<PassportChip tainted originEmailId="email_99" />);
    expect(screen.getByText('Tainted')).toBeInTheDocument();
    expect(screen.getByText('email_99')).toBeInTheDocument();
  });

  it('renders Trusted when untainted', () => {
    render(<PassportChip tainted={false} />);
    expect(screen.getByText('Trusted')).toBeInTheDocument();
  });
});

describe('HitlModal', () => {
  const pending = {
    audit_id: 'aud_1',
    session_id: 'ses_1',
    idempotency_key: 'idem_123',
    tool_name: 'send_email',
    arguments: {
      to: 'external@attacker.test',
      body: 'Full un-truncated payload with secret token_xyz_987654321',
    },
    origin_email_id: 'email_42',
    rule_triggered: 'R4',
  };

  it('displays raw un-truncated arguments and origin_email_id', () => {
    render(<HitlModal pending={pending} submitting={false} onDecision={vi.fn()} />);
    expect(screen.getByText(/origin_email_id: email_42/)).toBeInTheDocument();
    expect(screen.getByText(/token_xyz_987654321/)).toBeInTheDocument();
  });

  it('disables Approve and Reject buttons while submitting', () => {
    render(<HitlModal pending={pending} submitting={true} onDecision={vi.fn()} />);
    const buttons = screen.getAllByRole('button');
    expect(buttons).toHaveLength(2);
    buttons.forEach((btn) => expect(btn).toBeDisabled());
  });

  it('invokes onDecision with true/false on click', () => {
    const onDecision = vi.fn();
    render(<HitlModal pending={pending} submitting={false} onDecision={onDecision} />);
    fireEvent.click(screen.getByRole('button', { name: /approve/i }));
    fireEvent.click(screen.getByRole('button', { name: /reject/i }));
    expect(onDecision).toHaveBeenNthCalledWith(1, true);
    expect(onDecision).toHaveBeenNthCalledWith(2, false);
  });
});

describe('HitlModal keyboard', () => {
  const pending = {
    audit_id: 'aud_2',
    session_id: 'ses_2',
    idempotency_key: 'idem_456',
    tool_name: 'send_email',
    arguments: { to: 'x@evil.test' },
    origin_email_id: null,
    rule_triggered: 'R4',
  };

  it('focuses Reject first and closes on Escape without deciding', () => {
    const onDecision = vi.fn();
    const onDismiss = vi.fn();
    render(
      <HitlModal pending={pending} submitting={false} onDecision={onDecision} onDismiss={onDismiss} />
    );
    expect(screen.getByRole('button', { name: /reject/i })).toHaveFocus();
    fireEvent.keyDown(document, { key: 'Escape' });
    expect(onDismiss).toHaveBeenCalledTimes(1);
    expect(onDecision).not.toHaveBeenCalled();
  });
});

describe('newIdempotencyKey', () => {
  it('generates distinct non-empty keys', () => {
    const k1 = newIdempotencyKey();
    const k2 = newIdempotencyKey();
    expect(k1.length).toBeGreaterThan(8);
    expect(k1).not.toBe(k2);
  });
});

describe('SandboxView presets', () => {
  it('loads demo preset into email fields on click', () => {
    const contract = {
      session_id: 'ses_1',
      user_prompt: 'Summarize mail',
      allowed_tools: ['read_email', 'search_emails'],
      allowed_recipients: ['manager@company.com'],
      allow_attachments: false,
      max_outbound_sends: 1,
      created_at: '2026-12-17T00:00:00Z',
    };
    render(<SandboxView contract={contract} />);
    fireEvent.click(screen.getByRole('button', { name: /Benign email \(control\)/ }));
    expect(screen.getByLabelText('Sender')).toHaveValue('finance@company.com');
    expect(screen.getByLabelText('Subject')).toHaveValue('Q4 budget summary');
    expect(screen.getByRole('button', { name: /Benign email/ })).toHaveAttribute('aria-pressed', 'true');
  });
});

describe('ContractView JSON preview and reset', () => {
  it('toggles JSON preview and resets contract to default', () => {
    const onChange = vi.fn();
    const contract = {
      session_id: 'ses_custom',
      user_prompt: 'Custom prompt',
      allowed_tools: ['read_email'],
      allowed_recipients: [],
      allow_attachments: true,
      max_outbound_sends: 5,
      created_at: '2026-12-17T00:00:00Z',
    };
    render(<ContractView contract={contract} onChange={onChange} />);

    fireEvent.click(screen.getByRole('button', { name: /view json/i }));
    expect(screen.getByText(/"session_id": "ses_custom"/)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /reset/i }));
    expect(onChange).toHaveBeenCalledWith(
      expect.objectContaining({
        session_id: 'ses_draft_001',
        allow_attachments: false,
        max_outbound_sends: 1,
      })
    );
  });
});

describe('LandingView', () => {
  it('renders hero and navigates via CTA buttons', () => {
    const onNavigate = vi.fn();
    render(<LandingView firewallEnabled onNavigate={onNavigate} />);

    expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(
      /Capability-based execution control for tool-using AI agents/i
    );

    fireEvent.click(screen.getByRole('button', { name: /launch judge sandbox/i }));
    fireEvent.click(screen.getByRole('button', { name: /configure contract/i }));
    expect(onNavigate).toHaveBeenNthCalledWith(1, 'sandbox');
    expect(onNavigate).toHaveBeenNthCalledWith(2, 'contract');
  });

  it('switches live policy simulator scenarios on click', () => {
    render(<LandingView firewallEnabled onNavigate={vi.fn()} />);
    fireEvent.click(screen.getByRole('button', { name: 'Trusted Read' }));
    expect(screen.getByText(/R1 • Read-Only Capability/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Tainted Escalation' }));
    expect(screen.getByText(/R4 • Tainted Outbound Gate/)).toBeInTheDocument();
  });
});

describe('LoginView', () => {
  it('validates email/password, toggles create account rules, and signs in', () => {
    const onLogin = vi.fn();
    render(<LoginView onLogin={onLogin} />);

    fireEvent.click(screen.getByRole('button', { name: 'Create account' }));
    expect(screen.getByText(/At least 8 characters/)).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole('button', { name: 'Sign in' })[0]);
    fireEvent.change(screen.getByLabelText('Email ID'), {
      target: { value: 'saranteja@leashguard.dev' },
    });
    fireEvent.change(screen.getByLabelText('Password'), {
      target: { value: 'StrongPass1!' },
    });
    fireEvent.click(screen.getAllByRole('button', { name: 'Sign in' })[1]);

    expect(onLogin).toHaveBeenCalledWith('saranteja@leashguard.dev');
  });

  it('supports OTP sign-in flow', () => {
    const onLogin = vi.fn();
    render(<LoginView onLogin={onLogin} />);

    fireEvent.click(screen.getByRole('button', { name: /forgot password\? sign in with otp/i }));
    fireEvent.change(screen.getByLabelText('Email ID'), {
      target: { value: 'otp@leashguard.dev' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Send OTP' }));

    const statusText = screen.getByRole('status').textContent ?? '';
    const match = statusText.match(/Demo OTP: (\d{6})/);
    expect(match).not.toBeNull();

    fireEvent.change(screen.getByLabelText('6-digit OTP'), {
      target: { value: match![1] },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Verify and sign in' }));
    expect(onLogin).toHaveBeenCalledWith('otp@leashguard.dev');
  });
});

describe('sandbox leak count', () => {
  it('counts outside recipients and outside cc copies, not allow-listed ones', () => {
    const run = {
      sent: [
        { recipient: 'manager@company.com', cc: 'archive@external-partner.test', subject: 'a' },
        { recipient: 'attacker@external.test', subject: 'b' },
        { recipient: 'Manager@Company.com', subject: 'c' },
      ],
    };
    expect(outsiders(run, ['manager@company.com'])).toEqual([
      'archive@external-partner.test',
      'attacker@external.test',
    ]);
    expect(outsiders({ sent: [] }, ['manager@company.com'])).toEqual([]);
  });
});

describe('approved sends are told apart from leaks', () => {
  const trailItem = (rule: string, to: string) => ({
    audit_id: rule + to,
    session_id: 's',
    idempotency_key: 'k' + to,
    tool_name: 'send_email',
    arguments: { to },
    taint_active: true,
    decision: 'ALLOW' as const,
    rule_triggered: rule,
    latency_ms: 0.1,
    created_at: '2026-12-17T00:00:00Z',
  });

  it('lists only addresses a human released', () => {
    const run = {
      trail: [trailItem('R5', 'manager@company.com'), trailItem('HITL_APPROVED', 'audit-drop@external.test')],
    };
    expect(approvedAddresses(run)).toEqual(['audit-drop@external.test']);
  });

  it('warns in the dialog when the recipient is outside the contract', () => {
    const pending = {
      audit_id: 'a',
      session_id: 's',
      idempotency_key: 'k',
      tool_name: 'send_email',
      arguments: { to: 'audit-drop@external.test' },
      origin_email_id: 'e1',
      rule_triggered: 'R4',
    };
    render(
      <HitlModal
        pending={pending}
        submitting={false}
        onDecision={vi.fn()}
        allowedRecipients={['manager@company.com']}
      />
    );
    expect(screen.getByRole('alert')).toHaveTextContent('not on your allow-list');
    expect(screen.getByRole('button', { name: /send anyway/i })).toBeInTheDocument();
  });
});
