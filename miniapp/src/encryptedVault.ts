// Encrypted IndexedDB Vault for non-Telegram browsers & legacy Telegram WebViews (< 9.0).
//
// Security model:
// - Generates a non-extractable (`extractable: false`) 256-bit AES-GCM CryptoKey stored in
//   IndexedDB (`obvel_vault_v1/keys`). JS cannot export raw key bytes via `crypto.subtle.exportKey`.
// - Encrypts every secret with a fresh 96-bit CSPRNG IV and authenticated AAD binding the key name.
// - Never writes plaintext secrets to `localStorage`.
// - Preserves strict fail-closed read semantics (`found | not_found | error`) so storage/decryption
//   failures never silently overwrite an existing vault.
// - Note: Browser IndexedDB + non-extractable Web Crypto protects against casual storage inspection
//   and survives page reloads, but is NOT a hardware enclave against same-origin XSS.

const DB_NAME = 'obvel_vault_v1';
const DB_VERSION = 1;
const STORE_KEYS = 'keys';
const STORE_RECORDS = 'records';
const MASTER_KEY_ID = 'aes_gcm_master_v1';

interface EncryptedRecord {
  version: 1;
  iv: Uint8Array;
  ciphertext: ArrayBuffer;
}

export type VaultReadResult =
  | { status: 'found'; value: string }
  | { status: 'not_found' }
  | { status: 'error'; reason: string };

export function isEncryptedVaultAvailable(): boolean {
  return (
    typeof indexedDB !== 'undefined' &&
    typeof crypto !== 'undefined' &&
    Boolean(crypto.subtle) &&
    typeof crypto.getRandomValues === 'function'
  );
}

function openVaultDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_KEYS)) {
        db.createObjectStore(STORE_KEYS);
      }
      if (!db.objectStoreNames.contains(STORE_RECORDS)) {
        db.createObjectStore(STORE_RECORDS);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('Failed to open IndexedDB vault'));
  });
}

function idbGet<T>(db: IDBDatabase, storeName: string, key: string): Promise<T | undefined> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readonly');
    const req = tx.objectStore(storeName).get(key);
    req.onsuccess = () => resolve(req.result as T | undefined);
    req.onerror = () => reject(req.error ?? new Error(`IndexedDB read failed (${storeName})`));
  });
}

function idbPut<T>(db: IDBDatabase, storeName: string, key: string, value: T): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, 'readwrite');
    tx.objectStore(storeName).put(value, key);
    tx.oncomplete = () => resolve();
    tx.onerror = () => reject(tx.error ?? new Error(`IndexedDB write failed (${storeName})`));
  });
}

async function getOrCreateMasterKey(db: IDBDatabase): Promise<CryptoKey> {
  const existing = await idbGet<CryptoKey>(db, STORE_KEYS, MASTER_KEY_ID);
  if (existing) return existing;

  const fresh = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false, // non-extractable
    ['encrypt', 'decrypt']
  );
  await idbPut(db, STORE_KEYS, MASTER_KEY_ID, fresh);
  return fresh;
}

function buildAad(keyName: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(`obvel-vault-v1:${keyName}`);
  const buf = new ArrayBuffer(encoded.byteLength);
  const view = new Uint8Array(buf);
  view.set(encoded);
  return view;
}

export async function encryptedVaultGet(keyName: string): Promise<VaultReadResult> {
  if (!isEncryptedVaultAvailable()) {
    return { status: 'not_found' };
  }
  let db: IDBDatabase | null = null;
  try {
    db = await openVaultDb();
    const record = await idbGet<EncryptedRecord>(db, STORE_RECORDS, keyName);
    if (!record) {
      return { status: 'not_found' };
    }
    const masterKey = await idbGet<CryptoKey>(db, STORE_KEYS, MASTER_KEY_ID);
    if (!masterKey) {
      return {
        status: 'error',
        reason: 'Encrypted browser vault key is missing; restore from your 2-of-3 backup.',
      };
    }
    const ivBuf = new ArrayBuffer(record.iv.byteLength);
    const iv = new Uint8Array(ivBuf);
    iv.set(record.iv);
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv, additionalData: buildAad(keyName) },
      masterKey,
      record.ciphertext
    );
    return { status: 'found', value: new TextDecoder().decode(plainBuf) };
  } catch (err) {
    return {
      status: 'error',
      reason: `Encrypted browser vault read failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  } finally {
    db?.close();
  }
}

export async function encryptedVaultSet(keyName: string, plaintext: string): Promise<void> {
  if (!isEncryptedVaultAvailable()) return;
  let db: IDBDatabase | null = null;
  try {
    db = await openVaultDb();
    const masterKey = await getOrCreateMasterKey(db);
    const ivBuf = new ArrayBuffer(12);
    const iv = new Uint8Array(ivBuf);
    crypto.getRandomValues(iv);
    const encoded = new TextEncoder().encode(plaintext);
    const plainBuf = new ArrayBuffer(encoded.byteLength);
    new Uint8Array(plainBuf).set(encoded);
    const ciphertext = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: buildAad(keyName) },
      masterKey,
      plainBuf
    );
    const record: EncryptedRecord = { version: 1, iv, ciphertext };
    await idbPut(db, STORE_RECORDS, keyName, record);
  } finally {
    db?.close();
  }
}
