import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { EntityEditor } from './EntityEditor';
import { initialValues, payloadFor, validateValues, validDestination } from './entities';

describe('Validated catalog mutations', () => {
  it('accepts only canonical IPv4 destinations and does not silently accept full-tunnel or IPv6', () => {
    expect(validDestination('10.50.0.0/16')).toBe(true); expect(validDestination('10.50.0.1')).toBe(true);
    for (const value of ['10.50.0.1/16', '0.0.0.0/0', '::/0', '10.256.0.0/16', '10.1.1.1/33', '010.1.1.1']) expect(validDestination(value)).toBe(false);
  });

  it('validates scoped protocols and paired ordered ports', () => {
    const values = { ...initialValues('resources'), name: 'Resource', vpn_id: 'test-vpn', destination: '10.0.0.0/24', protocol: 'tcp', port_from: '443', port_to: '442' };
    expect(validateValues('resources', values).port_to).toMatch(/must not precede/);
    expect(validateValues('resources', { ...values, protocol: 'icmp' }).port_from).toMatch(/does not have ports/);
    expect(validateValues('resources', { ...values, port_to: '443' })).toEqual({});
  });

  it('never sends immutable network fields on PATCH and replaces group membership atomically', () => {
    const vpn = { ...initialValues('vpns'), name: 'Renamed VPN', worker_id: 'worker', interface_name: 'llwg0', server_address: '10.254.0.1/32', listen_port: '51820', endpoint: 'gateway.example.test:51820', country_code: 'DE', city: 'Frankfurt' };
    expect(payloadFor('vpns', vpn, true)).toEqual({ name: 'Renamed VPN', country_code: 'DE', city: 'Frankfurt', endpoint: 'gateway.example.test:51820' });
    expect(payloadFor('groups', { name: 'Research', user_ids: ['user-one', 'user-two'] }, true)).toEqual({ name: 'Research', user_ids: ['user-one', 'user-two'] });
    expect(payloadFor('groups', { name: 'Research', user_ids: [] }, false)).toEqual({ name: 'Research' });
  });

  it('rejects a grant expiry before its start', () => {
    const values = { subject_type: 'user', subject_id: 'u', configuration_id: 'c', valid_from: '2030-01-02T12:00', valid_until: '2030-01-01T12:00' };
    expect(validateValues('grants', values).valid_until).toMatch(/after the start/);
  });

  it('renders accessible form errors before calling save', async () => {
    const save = vi.fn(); render(<EntityEditor collection="resources" records={{ vpns: [] }} onClose={vi.fn()} onSave={save} />);
    await userEvent.click(screen.getByRole('button', { name: 'Create resource' }));
    expect(screen.getByLabelText('Resource name', { exact: false })).toHaveAttribute('aria-invalid', 'true');
    expect(screen.getByText('Enter a canonical IPv4 CIDR (not /0) or a single IPv4 address.')).toHaveAttribute('role', 'alert');
    expect(save).not.toHaveBeenCalled();
  });
});
