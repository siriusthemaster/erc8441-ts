import { describe, expect, it } from 'vitest';

import { createIndexedDbKeyStore, createKeySeal, KeySealError } from '../src/index.ts';
import type { KeySealKeyStore, KeySealStorage } from '../src/index.ts';

/** In-memory `sessionStorage` stand-in. `dump` shows everything a page script could copy out. */
class MemoryStorage implements KeySealStorage {
  readonly map = new Map<string, string>();
  get length(): number {
    return this.map.size;
  }
  key(index: number): string | null {
    return [...this.map.keys()][index] ?? null;
  }
  getItem(key: string): string | null {
    return this.map.get(key) ?? null;
  }
  setItem(key: string, value: string): void {
    this.map.set(key, value);
  }
  removeItem(key: string): void {
    this.map.delete(key);
  }
}

/** Minimal IndexedDB double: one database, one object store, requests settle on a microtask. */
function fakeIdb(): IDBFactory {
  const data = new Map<string, unknown>();
  const settle = <T>(result: T): IDBRequest<T> => {
    const req = {} as { result: T; onsuccess?: () => void };
    req.result = result;
    queueMicrotask(() => req.onsuccess?.());
    return req as unknown as IDBRequest<T>;
  };
  const store = {
    get: (k: string) => settle(data.get(k)),
    put: (v: unknown, k: string) => (data.set(k, v), settle(k)),
    delete: (k: string) => (data.delete(k), settle(undefined)),
  };
  return {
    open() {
      const tx = { objectStore: () => store, oncomplete: undefined as undefined | (() => void) };
      const db = {
        transaction: () => {
          // Complete after the body's requests have had time to settle.
          setTimeout(() => tx.oncomplete?.(), 0);
          return tx;
        },
        close() {},
        createObjectStore() {},
      };
      const req = { result: db } as { result: typeof db; onsuccess?: () => void; onupgradeneeded?: () => void };
      queueMicrotask(() => {
        req.onupgradeneeded?.();
        req.onsuccess?.();
      });
      return req as unknown as IDBOpenDBRequest;
    },
  } as unknown as IDBFactory;
}

function memoryKeyStore(): KeySealKeyStore & { current: CryptoKey | undefined } {
  const s = {
    current: undefined as CryptoKey | undefined,
    get: async () => s.current,
    getOrPut: async (c: CryptoKey) => (s.current ??= c),
    delete: async () => {
      s.current = undefined;
    },
  };
  return s;
}

const SECRET = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const hex = (b: Uint8Array): string => [...b].map((x) => x.toString(16).padStart(2, '0')).join('');

describe('key seal', () => {
  it('seals and unseals a secret', async () => {
    const seal = createKeySeal({ storage: new MemoryStorage(), keyStore: memoryKeyStore() });
    await seal.seal('viewing', SECRET);
    expect(seal.has('viewing')).toBe(true);
    expect(await seal.unseal('viewing')).toEqual(SECRET);
  });

  it('returns null for a name that was never sealed', async () => {
    const seal = createKeySeal({ storage: new MemoryStorage(), keyStore: memoryKeyStore() });
    expect(await seal.unseal('absent')).toBeNull();
    expect(seal.has('absent')).toBe(false);
  });

  it('writes no plaintext key byte to storage', async () => {
    const storage = new MemoryStorage();
    const seal = createKeySeal({ storage, keyStore: memoryKeyStore() });
    await seal.seal('viewing', SECRET);
    const stored = [...storage.map.values()].join('');
    expect(stored).not.toContain(hex(SECRET));
    expect(stored).not.toContain(btoa(String.fromCharCode(...SECRET)));
    expect(stored.includes(String.fromCharCode(...SECRET.slice(0, 8)))).toBe(false);
  });

  it('uses a fresh IV, so equal secrets give different ciphertexts', async () => {
    const storage = new MemoryStorage();
    const seal = createKeySeal({ storage, keyStore: memoryKeyStore() });
    await seal.seal('a', SECRET);
    await seal.seal('b', SECRET);
    expect(storage.getItem('keyseal:a')).not.toBe(storage.getItem('keyseal:b'));
  });

  it('creates a non-extractable AES-GCM key', async () => {
    const keyStore = memoryKeyStore();
    const seal = createKeySeal({ storage: new MemoryStorage(), keyStore });
    await seal.seal('viewing', SECRET);
    expect(keyStore.current?.extractable).toBe(false);
    expect(keyStore.current?.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
    await expect(crypto.subtle.exportKey('raw', keyStore.current as CryptoKey)).rejects.toThrow();
  });

  it('survives a reload: a new seal over the same stores still opens the entry', async () => {
    const storage = new MemoryStorage();
    const keyStore = memoryKeyStore();
    await createKeySeal({ storage, keyStore }).seal('sender', SECRET);
    const reloaded = createKeySeal({ storage, keyStore });
    expect(await reloaded.unseal('sender')).toEqual(SECRET);
  });

  it('reuses one key across seals', async () => {
    const keyStore = memoryKeyStore();
    const seal = createKeySeal({ storage: new MemoryStorage(), keyStore });
    await seal.seal('a', SECRET);
    const first = keyStore.current;
    await seal.seal('b', SECRET);
    expect(keyStore.current).toBe(first);
  });

  it('remove drops one entry and keeps the key', async () => {
    const keyStore = memoryKeyStore();
    const seal = createKeySeal({ storage: new MemoryStorage(), keyStore });
    await seal.seal('a', SECRET);
    await seal.seal('b', SECRET);
    seal.remove('a');
    expect(await seal.unseal('a')).toBeNull();
    expect(await seal.unseal('b')).toEqual(SECRET);
    expect(keyStore.current).toBeDefined();
  });

  it('clear removes the namespace entries and the key, leaves other storage alone', async () => {
    const storage = new MemoryStorage();
    storage.setItem('unrelated', 'keep');
    const keyStore = memoryKeyStore();
    const seal = createKeySeal({ storage, keyStore });
    await seal.seal('a', SECRET);
    await seal.seal('b', SECRET);
    await seal.clear();
    expect(storage.getItem('keyseal:a')).toBeNull();
    expect(storage.getItem('keyseal:b')).toBeNull();
    expect(storage.getItem('unrelated')).toBe('keep');
    expect(keyStore.current).toBeUndefined();
  });

  it('a ciphertext restored after clear cannot be opened: the key is gone', async () => {
    const storage = new MemoryStorage();
    const keyStore = memoryKeyStore();
    const seal = createKeySeal({ storage, keyStore });
    await seal.seal('a', SECRET);
    const copy = storage.getItem('keyseal:a') as string;
    await seal.clear();
    storage.setItem('keyseal:a', copy);
    await expect(seal.unseal('a')).rejects.toMatchObject({ code: 'seal-key-missing' });
    // A new key does not open the old ciphertext either.
    await seal.seal('b', SECRET);
    await expect(seal.unseal('a')).rejects.toMatchObject({ code: 'seal-corrupt' });
  });

  it('rejects a tampered entry', async () => {
    const storage = new MemoryStorage();
    const seal = createKeySeal({ storage, keyStore: memoryKeyStore() });
    await seal.seal('a', SECRET);
    const value = storage.getItem('keyseal:a') as string;
    const flipped = value.slice(0, -2) + (value.endsWith('AA') ? 'BB' : 'AA');
    storage.setItem('keyseal:a', flipped);
    await expect(seal.unseal('a')).rejects.toBeInstanceOf(KeySealError);
  });

  it('rejects a ciphertext moved to another name', async () => {
    const storage = new MemoryStorage();
    const seal = createKeySeal({ storage, keyStore: memoryKeyStore() });
    await seal.seal('a', SECRET);
    storage.setItem('keyseal:b', storage.getItem('keyseal:a') as string);
    await expect(seal.unseal('b')).rejects.toMatchObject({ code: 'seal-corrupt' });
  });

  it('rejects malformed entries and bad names', async () => {
    const storage = new MemoryStorage();
    const seal = createKeySeal({ storage, keyStore: memoryKeyStore() });
    await seal.seal('a', SECRET);
    storage.setItem('keyseal:junk', '***');
    storage.setItem('keyseal:short', 'AAAA');
    await expect(seal.unseal('junk')).rejects.toMatchObject({ code: 'seal-corrupt' });
    await expect(seal.unseal('short')).rejects.toMatchObject({ code: 'seal-corrupt' });
    await expect(seal.seal('', SECRET)).rejects.toMatchObject({ code: 'seal-invalid-name' });
    await expect(seal.seal('a:b', SECRET)).rejects.toMatchObject({ code: 'seal-invalid-name' });
  });

  it('namespaces do not see each other', async () => {
    const storage = new MemoryStorage();
    const keyStore = memoryKeyStore();
    const one = createKeySeal({ storage, keyStore, namespace: 'one' });
    const two = createKeySeal({ storage, keyStore, namespace: 'two' });
    await one.seal('k', SECRET);
    expect(await two.unseal('k')).toBeNull();
    await two.clear();
    // Clearing deletes the shared CryptoKey, so the other namespace's entry can no longer be opened.
    expect(one.has('k')).toBe(true);
    await expect(one.unseal('k')).rejects.toMatchObject({ code: 'seal-key-missing' });
  });

  it('throws seal-unavailable without sessionStorage or IndexedDB', () => {
    expect(() => createKeySeal({ keyStore: memoryKeyStore() })).toThrow(/sessionStorage/);
    expect(() => createKeySeal({ storage: new MemoryStorage() })).toThrow(/indexedDB/);
  });
});

describe('IndexedDB key store', () => {
  it('stores, returns and deletes the key, and the first writer wins', async () => {
    const store = createIndexedDbKeyStore(fakeIdb());
    expect(await store.get()).toBeUndefined();
    const make = (): Promise<CryptoKey> => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const first = await make();
    const second = await make();
    expect(await store.getOrPut(first)).toBe(first);
    expect(await store.getOrPut(second)).toBe(first);
    expect(await store.get()).toBe(first);
    await store.delete();
    expect(await store.get()).toBeUndefined();
  });

  it('drives a full seal, reload and clear cycle through the IndexedDB path', async () => {
    const storage = new MemoryStorage();
    const idb = fakeIdb();
    await createKeySeal({ storage, keyStore: createIndexedDbKeyStore(idb) }).seal('viewing', SECRET);
    const reloaded = createKeySeal({ storage, keyStore: createIndexedDbKeyStore(idb) });
    expect(await reloaded.unseal('viewing')).toEqual(SECRET);
    await reloaded.clear();
    expect(await reloaded.unseal('viewing')).toBeNull();
    expect(await createIndexedDbKeyStore(idb).get()).toBeUndefined();
  });
});
