import { describe, expect, it } from 'vitest';
import { guardStorage, safeIndexedDB, safeLocalStorage } from '../src/index.ts';

describe('safeStorage privacy-browser guards', () => {
  it('safeLocalStorage falls back when globalThis.localStorage getter throws SecurityError', () => {
    const origDesc = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      get() {
        throw new Error('SecurityError: The operation is insecure.');
      },
    });
    try {
      const store = safeLocalStorage();
      expect(store.isUsingFallback()).toBe(true);
      expect(store.getItem('k')).toBeNull();
      store.setItem('k', 'v1');
      expect(store.getItem('k')).toBe('v1');
      store.removeItem('k');
      expect(store.getItem('k')).toBeNull();
    } finally {
      if (origDesc) Object.defineProperty(globalThis, 'localStorage', origDesc);
      else delete (globalThis as Record<string, unknown>).localStorage;
    }
  });

  it('safeLocalStorage falls back when backing methods throw QuotaExceededError / SecurityError', () => {
    const throwing = {
      getItem(): string | null {
        throw new Error('SecurityError');
      },
      setItem(): void {
        throw new Error('QuotaExceededError');
      },
      removeItem(): void {
        throw new Error('SecurityError');
      },
    };
    const store = safeLocalStorage(throwing);
    store.setItem('cursor', '999');
    expect(store.isUsingFallback()).toBe(true);
    expect(store.getItem('cursor')).toBe('999');
    store.removeItem('cursor');
    expect(store.getItem('cursor')).toBeNull();
  });

  it('safeIndexedDB falls back when globalThis.indexedDB getter throws SecurityError', async () => {
    const origDesc = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    Object.defineProperty(globalThis, 'indexedDB', {
      configurable: true,
      get() {
        throw new Error('SecurityError: indexedDB disabled');
      },
    });
    try {
      const store = safeIndexedDB();
      await store.set('a', 'hello');
      expect(store.isUsingFallback()).toBe(true);
      expect(await store.get('a')).toBe('hello');
      await store.delete('a');
      expect(await store.get('a')).toBeNull();
    } finally {
      if (origDesc) Object.defineProperty(globalThis, 'indexedDB', origDesc);
      else delete (globalThis as Record<string, unknown>).indexedDB;
    }
  });

  it('safeIndexedDB falls back when indexedDB.open() throws or fires onerror', async () => {
    const throwingFactory = {
      open(): never {
        throw new Error('InvalidStateError: blocked');
      },
    };
    const s1 = safeIndexedDB({ factory: throwingFactory });
    await s1.set('x', '1');
    expect(s1.isUsingFallback()).toBe(true);
    expect(await s1.get('x')).toBe('1');

    const errorFactory = {
      open() {
        const req = {
          result: null as unknown,
          error: new Error('blocked'),
          onsuccess: null as ((ev: unknown) => void) | null,
          onerror: null as ((ev: unknown) => void) | null,
          onupgradeneeded: null as ((ev: unknown) => void) | null,
        };
        queueMicrotask(() => req.onerror?.({}));
        return req as never;
      },
    };
    const s2 = safeIndexedDB({ factory: errorFactory });
    await s2.set('y', '2');
    expect(s2.isUsingFallback()).toBe(true);
    expect(await s2.get('y')).toBe('2');
  });

  it('guardStorage catches async storage throws and retains values in memory', async () => {
    const broken = {
      async get(): Promise<string | null> {
        throw new Error('Storage denied');
      },
      async set(): Promise<void> {
        throw new Error('Storage denied');
      },
      async delete(): Promise<void> {
        throw new Error('Storage denied');
      },
    };
    const guarded = guardStorage(broken);
    await guarded.set('k', 'v');
    expect(guarded.isUsingFallback()).toBe(true);
    expect(await guarded.get('k')).toBe('v');
    await guarded.delete('k');
    expect(await guarded.get('k')).toBeNull();
  });
});
