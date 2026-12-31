import { describe, expect, it } from 'vitest';
import { guardStorage, safeIndexedDB, safeLocalStorage } from '../src/index.ts';

/** A sync store that still reads when it is full, as localStorage does over quota. */
function quotaStore(seed: Record<string, string>) {
  const m = new Map(Object.entries(seed));
  const state = { full: false, readsFail: false };
  const read = (k: string): string | null => {
    if (state.readsFail) throw new Error('SecurityError');
    return m.get(k) ?? null;
  };
  const write = (k: string, v: string): void => {
    if (state.full) throw new Error('QuotaExceededError');
    m.set(k, v);
  };
  const remove = (k: string): void => {
    if (state.full) throw new Error('InvalidStateError');
    m.delete(k);
  };
  return {
    m,
    state,
    sync: { getItem: read, setItem: write, removeItem: remove },
    async: { get: read, set: write, delete: remove },
  };
}

type Handler = ((ev: unknown) => void) | null;
type FakeRequest<T> = { result: T; error: unknown; onsuccess: Handler; onerror: Handler; onupgradeneeded: Handler };

/** Minimal IndexedDB: a write is applied at commit, and `failCommit` aborts after the request succeeded (quota). */
function fakeIdb(seed: Record<string, string>) {
  const m = new Map(Object.entries(seed));
  const state = { failCommit: false };
  const factory = {
    open() {
      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => undefined,
        transaction() {
          const tx = { oncomplete: null as Handler, onabort: null as Handler, objectStore: () => store };
          const run = (apply: () => unknown, isWrite: boolean) => {
            const req: FakeRequest<unknown> = { result: undefined, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
            setTimeout(() => {
              if (!isWrite) req.result = apply();
              req.onsuccess?.({});
              setTimeout(() => {
                if (isWrite && state.failCommit) return tx.onabort?.({});
                if (isWrite) apply();
                tx.oncomplete?.({});
              }, 1);
            }, 0);
            return req;
          };
          const store = {
            get: (k: string) => run(() => m.get(k), false),
            put: (v: string, k: string) => run(() => m.set(k, v), true),
            delete: (k: string) => run(() => m.delete(k), true),
          };
          return tx;
        },
      };
      const req: FakeRequest<typeof db> = { result: db, error: null, onsuccess: null, onerror: null, onupgradeneeded: null };
      queueMicrotask(() => req.onsuccess?.({}));
      return req;
    },
  };
  return { m, state, factory };
}

describe('storage guards after a storage failure', () => {
  it('safeLocalStorage: a failed write does not hide values already saved', () => {
    const q = quotaStore({ saved: 'old', other: 'kept', gone: 'x' });
    const s = safeLocalStorage(q.sync);
    q.state.full = true;
    s.setItem('saved', 'new');
    s.removeItem('gone');
    expect(s.isUsingFallback()).toBe(true);
    expect(s.getItem('other')).toBe('kept');
    expect(s.getItem('saved'), 'the newer session value wins over the stale saved one').toBe('new');
    expect(s.getItem('gone'), 'a removed key stays removed when the store refused the removal').toBe(null);
  });

  it('guardStorage: a failed write does not hide values already saved', async () => {
    const q = quotaStore({ saved: 'old', other: 'kept', gone: 'x' });
    const s = guardStorage(q.async);
    q.state.full = true;
    await s.set('saved', 'new');
    await s.delete('gone');
    expect(await s.get('other')).toBe('kept');
    expect(await s.get('saved')).toBe('new');
    expect(await s.get('gone')).toBe(null);
  });

  it('guards: a value read before the store went away is still served', async () => {
    const a = quotaStore({ k: 'v' });
    const local = safeLocalStorage(a.sync);
    expect(local.getItem('k')).toBe('v');
    a.state.readsFail = true;
    expect(local.getItem('k')).toBe('v');

    const b = quotaStore({ k: 'v' });
    const guarded = guardStorage(b.async);
    expect(await guarded.get('k')).toBe('v');
    b.state.readsFail = true;
    expect(await guarded.get('k')).toBe('v');
  });

  it('guards: nothing is written after the first failure, so a cursor is never saved without its payments', async () => {
    const q = quotaStore({});
    const s = guardStorage(q.async);
    q.state.full = true;
    await s.set('payments', '[1]');
    q.state.full = false;
    await s.set('cursor', '100');
    expect(q.m.has('cursor')).toBe(false);
    expect(await s.get('cursor')).toBe('100');
  });

  it('safeIndexedDB: a write whose transaction aborts at commit is a failed write', async () => {
    const idb = fakeIdb({ other: 'kept' });
    const s = safeIndexedDB({ factory: idb.factory });
    idb.state.failCommit = true;
    await s.set('payments', '[1]');
    expect(s.isUsingFallback(), 'set() must not resolve as saved before the commit').toBe(true);
    idb.state.failCommit = false;
    await s.set('cursor', '100');
    expect(idb.m.has('cursor'), 'cursor saved without its payments: they would be skipped after a reload').toBe(false);
    expect(await s.get('payments')).toBe('[1]');
    expect(await s.get('other')).toBe('kept');
  });

  it('safeIndexedDB: a committed write is saved and readable by a new instance', async () => {
    const idb = fakeIdb({});
    const s = safeIndexedDB({ factory: idb.factory });
    await s.set('k', 'v');
    expect(s.isUsingFallback()).toBe(false);
    expect(idb.m.get('k')).toBe('v');
    expect(await safeIndexedDB({ factory: idb.factory }).get('k')).toBe('v');
    await s.delete('k');
    expect(await s.get('k')).toBe(null);
  });
});
