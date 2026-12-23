/**
 * Browser key seal: viewing and one-time sender key bytes are encrypted with AES-256-GCM before they touch
 * `sessionStorage`. The AES key is a non-extractable `CryptoKey` kept in IndexedDB, so a copy of
 * `sessionStorage` alone, or a script that reads it, gets ciphertext it cannot open off the origin's
 * key store. No plaintext key byte is ever written to either store.
 *
 * Pattern after z0r0z #485. Storage and key store are injectable so the same code runs in tests.
 */

export type KeySealErrorCode = 'seal-unavailable' | 'seal-key-missing' | 'seal-corrupt' | 'seal-invalid-name';

/** Every failure the key seal throws on purpose. `code` is stable, `message` is for humans. */
export class KeySealError extends Error {
  readonly code: KeySealErrorCode;

  constructor(code: KeySealErrorCode, message: string) {
    super(message);
    this.name = 'KeySealError';
    this.code = code;
  }
}

/** The part of `Storage` the seal uses. `sessionStorage` satisfies it. */
export interface KeySealStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
  readonly length: number;
  key(index: number): string | null;
}

/** Holds the one non-extractable AES-GCM `CryptoKey`. `createIndexedDbKeyStore` is the browser default. */
export interface KeySealKeyStore {
  /** The stored key, or `undefined` when none exists. */
  get(): Promise<CryptoKey | undefined>;
  /** Stores `candidate` if no key exists yet and returns whichever key is now stored. */
  getOrPut(candidate: CryptoKey): Promise<CryptoKey>;
  /** Deletes the stored key. Every ciphertext sealed under it becomes unrecoverable. */
  delete(): Promise<void>;
}

export interface KeySealOptions {
  /** Defaults to `globalThis.sessionStorage`. */
  storage?: KeySealStorage;
  /** Defaults to an IndexedDB store named `key-seal`. */
  keyStore?: KeySealKeyStore;
  /** Prefix for storage entries, also bound into each ciphertext. Defaults to `keyseal`. */
  namespace?: string;
  /** Defaults to `globalThis.crypto`. */
  crypto?: Crypto;
}

export interface KeySeal {
  /** Encrypts `secret` and stores the ciphertext under `name`. The caller keeps and wipes `secret`. */
  seal(name: string, secret: Uint8Array): Promise<void>;
  /** The secret sealed under `name`, or `null` when none is stored. Throws on tampering or a lost key. */
  unseal(name: string): Promise<Uint8Array | null>;
  /** Whether a ciphertext is stored under `name`. Does not decrypt. */
  has(name: string): boolean;
  /** Removes the ciphertext stored under `name`. The CryptoKey stays. */
  remove(name: string): void;
  /** Removes every ciphertext in the namespace and deletes the CryptoKey. */
  clear(): Promise<void>;
}

const VERSION = 1;
const IV_LENGTH = 12;
const DEFAULT_NAMESPACE = 'keyseal';
const DB_NAME = 'key-seal';
const STORE_NAME = 'keys';
const KEY_ID = 'aes-gcm-v1';

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new KeySealError('seal-corrupt', 'stored value is not base64url');
  const padded = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
  const binary = atob(padded);
  const out: Uint8Array<ArrayBuffer> = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = (): void => resolve(req.result);
    req.onerror = (): void => reject(req.error);
  });
}

function finished(tx: IDBTransaction): Promise<void> {
  return new Promise((resolve, reject) => {
    tx.oncomplete = (): void => resolve();
    tx.onabort = (): void => reject(tx.error);
    tx.onerror = (): void => reject(tx.error);
  });
}

/**
 * IndexedDB-backed key store. `factory` defaults to `globalThis.indexedDB`. The CryptoKey is stored by
 * structured clone, which keeps it non-extractable: its bytes are never exposed to script.
 */
export function createIndexedDbKeyStore(factory?: IDBFactory, dbName: string = DB_NAME): KeySealKeyStore {
  const idb = factory ?? (globalThis as { indexedDB?: IDBFactory }).indexedDB;
  if (idb === undefined) throw new KeySealError('seal-unavailable', 'indexedDB is not available');

  const open = (): Promise<IDBDatabase> => {
    const req = idb.open(dbName, 1);
    req.onupgradeneeded = (): void => {
      req.result.createObjectStore(STORE_NAME);
    };
    return request(req);
  };

  const run = async <T>(mode: IDBTransactionMode, body: (store: IDBObjectStore) => Promise<T>): Promise<T> => {
    const db = await open();
    try {
      const tx = db.transaction(STORE_NAME, mode);
      const done = finished(tx);
      const result = await body(tx.objectStore(STORE_NAME));
      await done;
      return result;
    } finally {
      db.close();
    }
  };

  return {
    get: () => run('readonly', async (store) => (await request(store.get(KEY_ID))) as CryptoKey | undefined),
    getOrPut: (candidate) =>
      run('readwrite', async (store) => {
        // One transaction: two tabs racing to create the key both end up with the same winner.
        const existing = (await request(store.get(KEY_ID))) as CryptoKey | undefined;
        if (existing !== undefined) return existing;
        await request(store.put(candidate, KEY_ID));
        return candidate;
      }),
    delete: () => run('readwrite', async (store) => void (await request(store.delete(KEY_ID)))),
  };
}

function checkName(name: string): void {
  if (name.length === 0 || name.length > 128 || name.includes(':')) {
    throw new KeySealError('seal-invalid-name', 'name must be 1 to 128 characters and contain no colon');
  }
}

/**
 * Creates a key seal. Throws `seal-unavailable` when WebCrypto, `sessionStorage` or IndexedDB is missing and
 * no replacement was passed. Entries are `base64url(version || iv || ciphertext)` with the namespace and name
 * as GCM additional data, so a ciphertext copied under another name fails to open.
 */
export function createKeySeal(options: KeySealOptions = {}): KeySeal {
  const cryptoImpl = options.crypto ?? (globalThis as { crypto?: Crypto }).crypto;
  const storage = options.storage ?? (globalThis as { sessionStorage?: KeySealStorage }).sessionStorage;
  if (cryptoImpl?.subtle === undefined) throw new KeySealError('seal-unavailable', 'WebCrypto is not available');
  if (storage === undefined) throw new KeySealError('seal-unavailable', 'sessionStorage is not available');
  const subtle = cryptoImpl.subtle;
  const keyStore = options.keyStore ?? createIndexedDbKeyStore();
  const namespace = options.namespace ?? DEFAULT_NAMESPACE;
  const prefix = `${namespace}:`;
  const slot = (name: string): string => prefix + name;
  const aad = (name: string): Uint8Array<ArrayBuffer> => new TextEncoder().encode(`${namespace}:${name}`);

  const keyForSealing = async (): Promise<CryptoKey> => {
    const existing = await keyStore.get();
    if (existing !== undefined) return existing;
    const candidate = await subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    return keyStore.getOrPut(candidate);
  };

  return {
    async seal(name, secret) {
      checkName(name);
      const key = await keyForSealing();
      const iv = cryptoImpl.getRandomValues(new Uint8Array(IV_LENGTH));
      const encrypted = new Uint8Array(
        await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(name) }, key, new Uint8Array(secret)),
      );
      const record = new Uint8Array(1 + IV_LENGTH + encrypted.length);
      record[0] = VERSION;
      record.set(iv, 1);
      record.set(encrypted, 1 + IV_LENGTH);
      storage.setItem(slot(name), toBase64Url(record));
    },

    async unseal(name) {
      checkName(name);
      const stored = storage.getItem(slot(name));
      if (stored === null) return null;
      const record = fromBase64Url(stored);
      if (record.length < 1 + IV_LENGTH + 16 || record[0] !== VERSION) {
        throw new KeySealError('seal-corrupt', 'sealed entry has an unknown version or is too short');
      }
      const key = await keyStore.get();
      if (key === undefined) throw new KeySealError('seal-key-missing', 'the sealing key is gone; the entry cannot be opened');
      try {
        const plain = await subtle.decrypt(
          { name: 'AES-GCM', iv: record.slice(1, 1 + IV_LENGTH), additionalData: aad(name) },
          key,
          record.slice(1 + IV_LENGTH),
        );
        return new Uint8Array(plain);
      } catch {
        throw new KeySealError('seal-corrupt', 'sealed entry failed authentication');
      }
    },

    has(name) {
      checkName(name);
      return storage.getItem(slot(name)) !== null;
    },

    remove(name) {
      checkName(name);
      storage.removeItem(slot(name));
    },

    async clear() {
      const doomed: string[] = [];
      for (let i = 0; i < storage.length; i += 1) {
        const k = storage.key(i);
        if (k !== null && k.startsWith(prefix)) doomed.push(k);
      }
      for (const k of doomed) storage.removeItem(k);
      await keyStore.delete();
    },
  };
}
