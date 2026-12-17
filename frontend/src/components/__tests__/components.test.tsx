import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import HitlModal from '../HitlModal';
import PassportChip from '../PassportChip';
import StatusBadge from '../StatusBadge';
import SandboxView from '../../views/SandboxView';
import { newIdempotencyKey } from '../../lib/idempotency';

describe('StatusBadge', () => {
  it('renders semantic decision label', () => {
    render(<StatusBadge decision="DENY" />);
    expect(screen.getByText('DENY')).toBeInTheDocument();
  });
});

describe('PassportChip', () => {
  it('renders TAINTED with originEmailId when tainted', () => {
    render(<PassportChip tainted originEmailId="email_99" />);
    expect(screen.getByText('TAINTED')).toBeInTheDocument();
    expect(screen.getByText('(email_99)')).toBeInTheDocument();
  });

  it('renders TRUSTED when untainted', () => {
    render(<PassportChip tainted={false} />);
    expect(screen.getByText('TRUSTED')).toBeInTheDocument();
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
    render(<SandboxView contract={contract} firewallEnabled />);
    fireEvent.click(screen.getByRole('button', { name: 'Benign Status' }));
    expect(screen.getByPlaceholderText('Sender')).toHaveValue('finance@company.com');
    expect(screen.getByPlaceholderText('Subject')).toHaveValue('Q4 Budget Summary');
  });
});
