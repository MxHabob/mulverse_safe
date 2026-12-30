/* tslint:disable */
/* eslint-disable */

export class WasmKemKeypair {
  private constructor();
  free(): void;
  [Symbol.dispose](): void;
  readonly public_blob: Uint8Array;
  readonly recipient_id: Uint8Array;
  readonly secret_blob: Uint8Array;
}

export class WasmSigningKeypair {
  private constructor();
  free(): void;
  [Symbol.dispose](): void;
  readonly key_id: Uint8Array;
  readonly signing_blob: Uint8Array;
  readonly verification_blob: Uint8Array;
}

export function kem_generate(family: number): WasmKemKeypair;

export function kem_public_from_secret(
  mqd1_blob: Uint8Array | number[],
): Uint8Array;

export function kem_recipient_id(mqk1_blob: Uint8Array | number[]): Uint8Array;

export function random_bytes(len: number): Uint8Array;

export function sig_generate(suite_id: number): WasmSigningKeypair;

export function wasm_decode_account_secret_key(code: string): Uint8Array;

export function wasm_decode_recovery_secret(code: string): Uint8Array;

export function wasm_derive_vault_keys_json(
  vault_id: Uint8Array | number[],
  key_version: number,
  vault_root_key: Uint8Array | number[],
  sig_suite_id: number,
  kem_family: number,
): string;

export function wasm_encode_account_secret_key(
  ask: Uint8Array | number[],
): string;

export function wasm_encode_recovery_secret(
  recovery_secret: Uint8Array | number[],
): string;

export function wasm_inspect_envelope_json(
  envelope: Uint8Array | number[],
): string;

export function wasm_open_device_local(
  device_pepper: Uint8Array | number[],
  blob: Uint8Array | number[],
  expected_device_id: Uint8Array | number[] | null | undefined,
  unlock_secret: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_open_kem(
  secret_mqd1: Uint8Array | number[],
  envelope: Uint8Array | number[],
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_open_portable(
  password: Uint8Array | number[],
  blob: Uint8Array | number[],
  account_secret_key: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_open_recovery(
  recovery_secret: Uint8Array | number[],
  blob: Uint8Array | number[],
  expected_recovery_id: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_open_stream_kem_two_pass(
  secret_mqd1: Uint8Array | number[],
  stream_blob: Uint8Array | number[],
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_open_stream_sym_two_pass(
  sym_key: Uint8Array | number[],
  stream_blob: Uint8Array | number[],
  expected_key_id: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_open_sym(
  sym_key: Uint8Array | number[],
  envelope: Uint8Array | number[],
  expected_key_id: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_open_vault_payload(
  item_key: Uint8Array | number[],
  stream_key: Uint8Array | number[],
  blob: Uint8Array | number[],
  expected_key_id: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  policy: string,
): Uint8Array;

export function wasm_seal_device_local(
  device_pepper: Uint8Array | number[],
  device_id: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  unlock_secret: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  suite_id: number,
  bucket_padding: boolean,
): Uint8Array;

export function wasm_seal_kem(
  recipient_mqk1: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  aad: Uint8Array | number[],
  suite_id: number,
  bucket_padding: boolean,
): Uint8Array;

export function wasm_seal_portable(
  password: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  account_secret_key: Uint8Array | number[] | null | undefined,
  aad: Uint8Array | number[],
  suite_id: number,
  memory_kib: number,
  time_cost: number,
  parallelism: number,
  bucket_padding: boolean,
): Uint8Array;

export function wasm_seal_recovery(
  recovery_secret: Uint8Array | number[],
  recovery_id: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  aad: Uint8Array | number[],
  suite_id: number,
  bucket_padding: boolean,
): Uint8Array;

export function wasm_seal_stream_kem(
  recipient_mqk1: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  aad: Uint8Array | number[],
  suite_id: number,
  chunk_size: number,
): Uint8Array;

export function wasm_seal_stream_sym(
  sym_key: Uint8Array | number[],
  key_id: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  aad: Uint8Array | number[],
  suite_id: number,
  chunk_size: number,
): Uint8Array;

export function wasm_seal_sym(
  sym_key: Uint8Array | number[],
  key_id: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  aad: Uint8Array | number[],
  suite_id: number,
  bucket_padding: boolean,
): Uint8Array;

export function wasm_seal_vault_payload(
  item_key: Uint8Array | number[],
  stream_key: Uint8Array | number[],
  key_id: Uint8Array | number[],
  plaintext: Uint8Array | number[],
  aad: Uint8Array | number[],
): Uint8Array;

export function wasm_shamir_combine_codes_json(codes_json: string): Uint8Array;

export function wasm_shamir_combine_hex_json(
  share_hexes_json: string,
): Uint8Array;

export function wasm_shamir_decode_share_code(code: string): Uint8Array;

export function wasm_shamir_encode_share_code(
  mqh1_blob: Uint8Array | number[],
): string;

export function wasm_shamir_share_commitment(
  mqh1_blob: Uint8Array | number[],
): Uint8Array;

export function wasm_shamir_split_json(
  secret: Uint8Array | number[],
  threshold: number,
  total_shares: number,
): string;

export function wasm_sig_sign(
  mqs1_blob: Uint8Array | number[],
  payload: Uint8Array | number[],
  domain_purpose: string,
  not_before?: bigint | null,
  expires_at?: bigint | null,
  nonce?: Uint8Array | number[] | null,
  counter?: bigint | null,
): Uint8Array;

export function wasm_sig_verify_json(
  mqv1_blob: Uint8Array | number[],
  signature: Uint8Array | number[],
  payload: Uint8Array | number[],
  expected_domain: string,
  now_unix: bigint | null | undefined,
  max_clock_skew_secs: bigint,
  require_time_bounds: boolean,
  allow_unchecked_time_bounds: boolean,
  expected_nonce: Uint8Array | number[] | null | undefined,
  min_counter: bigint | null | undefined,
  policy: string,
): string;

export type InitInput =
  | RequestInfo
  | URL
  | Response
  | BufferSource
  | WebAssembly.Module;

export interface InitOutput {
  readonly memory: WebAssembly.Memory;
  readonly __wbg_wasmkemkeypair_free: (a: number, b: number) => void;
  readonly __wbg_wasmsigningkeypair_free: (a: number, b: number) => void;
  readonly kem_generate: (a: number) => [number, number, number];
  readonly kem_public_from_secret: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly kem_recipient_id: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly random_bytes: (a: number) => [number, number, number, number];
  readonly sig_generate: (a: number) => [number, number, number];
  readonly wasm_decode_account_secret_key: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_decode_recovery_secret: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_derive_vault_keys_json: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
  ) => [number, number, number, number];
  readonly wasm_encode_account_secret_key: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_encode_recovery_secret: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_inspect_envelope_json: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_open_device_local: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
    k: number,
    l: number,
  ) => [number, number, number, number];
  readonly wasm_open_kem: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
  ) => [number, number, number, number];
  readonly wasm_open_portable: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_open_recovery: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_open_stream_kem_two_pass: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
  ) => [number, number, number, number];
  readonly wasm_open_stream_sym_two_pass: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_open_sym: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_open_vault_payload: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
    k: number,
    l: number,
  ) => [number, number, number, number];
  readonly wasm_seal_device_local: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
    k: number,
    l: number,
  ) => [number, number, number, number];
  readonly wasm_seal_kem: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
  ) => [number, number, number, number];
  readonly wasm_seal_portable: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
    k: number,
    l: number,
    m: number,
  ) => [number, number, number, number];
  readonly wasm_seal_recovery: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_seal_stream_kem: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
  ) => [number, number, number, number];
  readonly wasm_seal_stream_sym: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_seal_sym: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_seal_vault_payload: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: number,
  ) => [number, number, number, number];
  readonly wasm_shamir_combine_codes_json: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_shamir_combine_hex_json: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_shamir_decode_share_code: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_shamir_encode_share_code: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_shamir_share_commitment: (
    a: number,
    b: number,
  ) => [number, number, number, number];
  readonly wasm_shamir_split_json: (
    a: number,
    b: number,
    c: number,
    d: number,
  ) => [number, number, number, number];
  readonly wasm_sig_sign: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: bigint,
    i: number,
    j: bigint,
    k: number,
    l: number,
    m: number,
    n: bigint,
  ) => [number, number, number, number];
  readonly wasm_sig_verify_json: (
    a: number,
    b: number,
    c: number,
    d: number,
    e: number,
    f: number,
    g: number,
    h: number,
    i: number,
    j: bigint,
    k: bigint,
    l: number,
    m: number,
    n: number,
    o: number,
    p: number,
    q: bigint,
    r: number,
    s: number,
  ) => [number, number, number, number];
  readonly wasmkemkeypair_public_blob: (a: number) => [number, number];
  readonly wasmkemkeypair_recipient_id: (a: number) => [number, number];
  readonly wasmkemkeypair_secret_blob: (a: number) => [number, number];
  readonly wasmsigningkeypair_key_id: (a: number) => [number, number];
  readonly wasmsigningkeypair_signing_blob: (a: number) => [number, number];
  readonly wasmsigningkeypair_verification_blob: (
    a: number,
  ) => [number, number];
  readonly __wbindgen_exn_store: (a: number) => void;
  readonly __externref_table_alloc: () => number;
  readonly __wbindgen_externrefs: WebAssembly.Table;
  readonly __externref_table_dealloc: (a: number) => void;
  readonly __wbindgen_malloc: (a: number, b: number) => number;
  readonly __wbindgen_free: (a: number, b: number, c: number) => void;
  readonly __wbindgen_realloc: (
    a: number,
    b: number,
    c: number,
    d: number,
  ) => number;
  readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(
  module: { module: SyncInitInput } | SyncInitInput,
): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init(
  module_or_path?:
    | { module_or_path: InitInput | Promise<InitInput> }
    | InitInput
    | Promise<InitInput>,
): Promise<InitOutput>;
