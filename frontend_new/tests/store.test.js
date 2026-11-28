import { describe, it, expect } from 'vitest';
import { Store } from '../src/store.js';

describe('Store Pub/Sub', () => {
  it('initializes with given state', () => {
    const s = new Store({ count: 1, theme: 'light' });
    expect(s.getState().count).toBe(1);
    expect(s.getState().theme).toBe('light');
  });

  it('updates state via setState patch', () => {
    const s = new Store({ count: 1 });
    s.setState({ count: 5 });
    expect(s.getState().count).toBe(5);
  });

  it('notifies subscribers on setState', () => {
    const s = new Store({ activeScan: null });
    let notifiedState = null;
    const unsubscribe = s.subscribe((state) => {
      notifiedState = state;
    });

    s.setState({ activeScan: { scan_id: 42 } });
    expect(notifiedState).not.toBeNull();
    expect(notifiedState.activeScan.scan_id).toBe(42);

    // Unsubscribe
    unsubscribe();
    s.setState({ activeScan: { scan_id: 99 } });
    expect(notifiedState.activeScan.scan_id).toBe(42);
  });
});
