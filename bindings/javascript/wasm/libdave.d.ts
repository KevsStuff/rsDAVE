export type ByteInput = ArrayBuffer | ArrayBufferView | number[];
export type ByteOutput = ArrayBuffer;
export type OptionalByteOutput = ArrayBuffer | null;
export type OptionalRoster = Record<string, ArrayBuffer> | null;
export type CommitResult = {failed: boolean; ignored: boolean; rosterUpdate: OptionalRoster};
export type KeyRatchetInput = {cipherSuite: number; baseSecret: ByteInput} | null;
export type KeyRatchetOutput = {cipherSuite: number; baseSecret: ArrayBuffer} | null;
export interface ClassHandle {
  [Symbol.dispose](): void;
  clone(): this;
  delete(): void;
  deleteLater(): this;
  isAliasOf(other: ClassHandle): boolean;
  isDeleted(): boolean;
}
export interface SignaturePrivateKey extends ClassHandle {}
export interface TransientKeys extends ClassHandle {
  GetTransientPrivateKey(version: number): SignaturePrivateKey;
  Clear(): void;
}
export interface Session extends ClassHandle {
  Init(version: number, groupId: bigint, userId: string, key: SignaturePrivateKey | null): void;
  Reset(): void;
  SetProtocolVersion(version: number): void;
  GetProtocolVersion(): number;
  GetLastEpochAuthenticator(): ByteOutput;
  SetExternalSender(value: ByteInput | null): void;
  AddRecognizedUser(id: string): void;
  RemoveRecognizedUser(id: string): void;
  GetMarshalledKeyPackage(): ByteOutput;
  ProcessProposals(value: ByteInput): OptionalByteOutput;
  ProcessCommit(value: ByteInput): CommitResult;
  ProcessWelcome(value: ByteInput): OptionalRoster;
  GetKeyRatchet(id: string): KeyRatchetOutput;
}
export interface MediaType { readonly value: 0 | 1 }
export interface Codec { readonly value: 0 | 1 | 2 | 3 | 4 | 5 | 6 }
export interface LoggingSeverity { readonly value: 0 | 1 | 2 | 3 | 4 }
export interface Encryptor extends ClassHandle {
  SetKeyRatchet(key: KeyRatchetInput): void;
  SetPassthroughMode(enabled: boolean): void;
  AssignSsrcToCodec(ssrc: number, codec: Codec): void;
  GetProtocolVersion(): number;
  GetMaxCiphertextByteSize(media: MediaType, size: number): number;
  Encrypt(media: MediaType, ssrc: number, pointer: number, length: number, capacity: number): number;
  SetProtocolVersionChangedCallback(callback: () => void): void;
}
export interface Decryptor extends ClassHandle {
  TransitionToKeyRatchet(key: KeyRatchetInput): void;
  TransitionToPassthroughMode(enabled: boolean): void;
  GetMaxPlaintextByteSize(media: MediaType, size: number): number;
  Decrypt(media: MediaType, pointer: number, length: number, capacity: number): number;
}
export interface MainModule {
  readonly HEAPU8: Uint8Array;
  _malloc(size: number): number;
  _free(ptr: number): void;
  ccall(name: string, result: string | null, argumentTypes: string[], args: unknown[]): unknown;
  flushPendingDeletes(): void;
  setDelayFunction(schedule: ((flush: () => void) => void) | null): void;
  kInitTransitionId: number;
  kDisabledVersion: number;
  MaxSupportedProtocolVersion(): number;
  SetLogSeverity(level: LoggingSeverity): void;
  GetLogSeverity(): LoggingSeverity;
  MediaType: Record<'Audio' | 'Video', MediaType>;
  Codec: Record<'Unknown' | 'Opus' | 'VP8' | 'VP9' | 'H264' | 'H265' | 'AV1', Codec>;
  LoggingSeverity: Record<'LS_VERBOSE' | 'LS_INFO' | 'LS_WARNING' | 'LS_ERROR' | 'LS_NONE', LoggingSeverity>;
  Session: new(context: string, authSessionId: string, failure: (source: string, reason: string) => void) => Session;
  Encryptor: new() => Encryptor;
  Decryptor: new() => Decryptor;
  TransientKeys: new() => TransientKeys;
  SignaturePrivateKey: {readonly prototype: SignaturePrivateKey};
}
export type DaveModule = MainModule;
export interface ModuleOptions {
  wasmBinary?: ArrayBuffer | Uint8Array;
  locateFile?: (path: string, prefix: string) => string;
  instantiateWasm?: (imports: WebAssembly.Imports, success: (instance: WebAssembly.Instance) => void) => unknown;
}
export declare function DaveModuleFactory(options?: ModuleOptions): Promise<MainModule>;
export default DaveModuleFactory;
