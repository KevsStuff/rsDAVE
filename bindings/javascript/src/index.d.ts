export function generateDisplayableCode(data: Uint8Array, desiredLength: number, groupSize: number): string;
export function generateKeyFingerprint(version: number, key: Uint8Array, userId: string): Promise<Uint8Array>;
export function generatePairwiseFingerprint(version: number, keyA: Uint8Array, userIdA: string, keyB: Uint8Array, userIdB: string): Promise<Uint8Array>;
export function serializeKey(data: Uint8Array): string;
