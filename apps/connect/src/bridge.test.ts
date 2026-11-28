import { afterEach, describe, expect, it, vi } from 'vitest';
import { invoke } from '@tauri-apps/api/core';
import { createDesktopBridge } from './bridge';

vi.mock('@tauri-apps/api/core', () => ({ invoke: vi.fn() }));
afterEach(() => { delete (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__; });

describe('JavaScript bridge boundary', () => {
  it('calls only named Tauri operations and never fetches the service URL or token', async () => {
    (window as unknown as Record<string, unknown>).__TAURI_INTERNALS__ = {};
    const fetch = vi.spyOn(globalThis, 'fetch'); const native = createDesktopBridge();
    vi.mocked(invoke).mockResolvedValue({});
    await native.select(['configuration-id']);
    expect(invoke).toHaveBeenCalledWith('linklet_select', { request: { selected_configurations: ['configuration-id'] } });
    expect(fetch).not.toHaveBeenCalled();
    await native.catalog(); expect(invoke).toHaveBeenCalledWith('linklet_catalog', undefined);
  });

  it('returns bridge unavailable without attempting a browser IPC request', async () => {
    const native = createDesktopBridge();
    expect(native.available).toBe(false);
    await expect(native.status()).rejects.toMatchObject({ code: 'bridge_unavailable' });
  });
});
