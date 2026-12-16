// Matches upstream integrationPath.ts persistedStateKey exactly. Never clear the
// unscoped `persistedState` key or any unrelated application storage.
const BLOODHOUND_STATE = /^bloodhound:\/integrations\/bloodhound\/[1-9]\d*:persistedState$/
export const BLOODHOUND_IDENTITY_KEY = "brosec:bloodhound:identity:v1"

export function clearBloodHoundState(storage: Storage = localStorage): void {
  const keys: string[] = []
  for (let index = 0; index < storage.length; index++) {
    const key = storage.key(index)
    if (key && BLOODHOUND_STATE.test(key)) keys.push(key)
  }
  for (const key of keys) storage.removeItem(key)
}

// Identity comes only from authenticated /api/me, never login form input or a
// company ID. The marker is a cleanup hint, not an authorization boundary.
export function bindBloodHoundIdentity(username: string, storage: Storage = localStorage): void {
  if (typeof username !== "string" || !username.trim()) throw new Error("Не удалось определить пользователя BroSec")
  if (storage.getItem(BLOODHOUND_IDENTITY_KEY) !== username) {
    clearBloodHoundState(storage)
    storage.setItem(BLOODHOUND_IDENTITY_KEY, username)
  }
}

export function clearBloodHoundIdentity(storage: Storage = localStorage): void {
  clearBloodHoundState(storage)
  storage.removeItem(BLOODHOUND_IDENTITY_KEY)
}