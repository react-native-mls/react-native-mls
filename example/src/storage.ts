// Saves MLS state encrypted on the device.
//
// A 256-bit AES key lives in expo-secure-store (iOS Keychain / Android
// Keystore). Each state is encrypted with it (AES-GCM from expo-crypto) and
// stored in expo-sqlite/kv-store: the client under one entry, each group under
// its own. Group state grows with the group, so it is usually too large for
// the Keychain itself; only the small key lives there.
//
// Needs expo-crypto 58.0.9 or later: earlier versions have Android bugs in
// AES-GCM (AESSealedData.fromCombined() with base64 input, and decryption
// returning extra bytes).
import * as SecureStore from 'expo-secure-store';
import Storage from 'expo-sqlite/kv-store';
import {
  AESEncryptionKey,
  AESSealedData,
  aesDecryptAsync,
  aesEncryptAsync,
} from 'expo-crypto';
import {
  MlsClient,
  toHex,
  utf8Encode,
} from '@react-native-mls/react-native-mls';

const KEY_NAME = 'mls-state-key'; // expo-secure-store: the AES key
const CLIENT = 'mls-client'; // expo-sqlite/kv-store: the client state
const GROUP = 'mls-group:'; // expo-sqlite/kv-store: one entry per group

async function getKey(): Promise<AESEncryptionKey | null> {
  const stored = await SecureStore.getItemAsync(KEY_NAME);
  return stored ? AESEncryptionKey.import(stored, 'base64') : null;
}

// The key, once loaded or created. Shared by concurrent saves: if two saves
// on first run each created a key, the second would replace the first in
// SecureStore and whatever was sealed with the first could never be read.
let keyPromise: Promise<AESEncryptionKey> | undefined;

function getOrCreateKey(): Promise<AESEncryptionKey> {
  keyPromise ??= loadOrCreateKey().catch((e) => {
    keyPromise = undefined; // try again next time
    throw e;
  });
  return keyPromise;
}

async function loadOrCreateKey(): Promise<AESEncryptionKey> {
  const existing = await getKey();
  if (existing) return existing;
  const key = await AESEncryptionKey.generate();
  await SecureStore.setItemAsync(KEY_NAME, await key.encoded('base64'), {
    // Not synced to other devices or restored from backups: MLS state must
    // never run on two devices or be rolled back.
    // This makes the key unreadable while the device is locked. If your app
    // decrypts messages in the background (for example from a push
    // notification), use AFTER_FIRST_UNLOCK_THIS_DEVICE_ONLY instead.
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
  });
  return key;
}

async function seal(name: string, state: Uint8Array): Promise<void> {
  const sealed = await aesEncryptAsync(state, await getOrCreateKey(), {
    // Binds the ciphertext to its entry, so entries can't be swapped.
    additionalData: utf8Encode(name),
  });
  await Storage.setItem(name, await sealed.combined('base64'));
}

async function open(
  name: string,
  key: AESEncryptionKey
): Promise<Uint8Array | null> {
  const stored = await Storage.getItem(name);
  if (!stored) return null;
  return aesDecryptAsync(AESSealedData.fromCombined(stored), key, {
    additionalData: utf8Encode(name),
  });
}

/** Saves the client: its signature key and unused key packages, no groups. */
export const saveClient = (clientState: Uint8Array) =>
  seal(CLIENT, clientState);

/** Saves one group, so an operation writes only the group it changed. */
export const saveGroup = (groupId: Uint8Array, groupState: Uint8Array) =>
  seal(GROUP + toHex(groupId), groupState);

/** Deletes a saved group, e.g. after `client.deleteGroup(groupId)`. */
export const removeGroup = (groupId: Uint8Array) =>
  Storage.removeItem(GROUP + toHex(groupId));

/** Restores the client and all its groups. Call once per app run. */
export async function loadClient(): Promise<MlsClient | null> {
  const key = await getKey();
  // No key (first run, or the app data came from a backup on a new device):
  // start a new client.
  if (!key) return null;
  const clientState = await open(CLIENT, key);
  if (!clientState) return null;
  const client = MlsClient.restore(clientState);
  for (const name of await Storage.getAllKeys()) {
    if (!name.startsWith(GROUP)) continue;
    const groupState = await open(name, key);
    if (groupState) client.importGroup(groupState);
  }
  return client;
}

/** Deletes the key and every saved state, e.g. when the user signs out. */
export async function clearStorage(): Promise<void> {
  for (const name of await Storage.getAllKeys()) {
    if (name === CLIENT || name.startsWith(GROUP)) {
      await Storage.removeItem(name);
    }
  }
  await SecureStore.deleteItemAsync(KEY_NAME);
  keyPromise = undefined;
}
