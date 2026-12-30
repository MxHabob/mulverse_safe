/* tslint:disable */
/* eslint-disable */
export const memory: WebAssembly.Memory;
export const __wbg_wasmkemkeypair_free: (a: number, b: number) => void;
export const __wbg_wasmsigningkeypair_free: (a: number, b: number) => void;
export const kem_generate: (a: number) => [number, number, number];
export const kem_public_from_secret: (
  a: number,
  b: number,
) => [number, number, number, number];
export const kem_recipient_id: (
  a: number,
  b: number,
) => [number, number, number, number];
export const random_bytes: (a: number) => [number, number, number, number];
export const sig_generate: (a: number) => [number, number, number];
export const wasm_decode_account_secret_key: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_decode_recovery_secret: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_derive_vault_keys_json: (
  a: number,
  b: number,
  c: number,
  d: number,
  e: number,
  f: number,
  g: number,
) => [number, number, number, number];
export const wasm_encode_account_secret_key: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_encode_recovery_secret: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_inspect_envelope_json: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_open_device_local: (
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
export const wasm_open_kem: (
  a: number,
  b: number,
  c: number,
  d: number,
  e: number,
  f: number,
  g: number,
  h: number,
) => [number, number, number, number];
export const wasm_open_portable: (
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
export const wasm_open_recovery: (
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
export const wasm_open_stream_kem_two_pass: (
  a: number,
  b: number,
  c: number,
  d: number,
  e: number,
  f: number,
  g: number,
  h: number,
) => [number, number, number, number];
export const wasm_open_stream_sym_two_pass: (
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
export const wasm_open_sym: (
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
export const wasm_open_vault_payload: (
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
export const wasm_seal_device_local: (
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
export const wasm_seal_kem: (
  a: number,
  b: number,
  c: number,
  d: number,
  e: number,
  f: number,
  g: number,
  h: number,
) => [number, number, number, number];
export const wasm_seal_portable: (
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
export const wasm_seal_recovery: (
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
export const wasm_seal_stream_kem: (
  a: number,
  b: number,
  c: number,
  d: number,
  e: number,
  f: number,
  g: number,
  h: number,
) => [number, number, number, number];
export const wasm_seal_stream_sym: (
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
export const wasm_seal_sym: (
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
export const wasm_seal_vault_payload: (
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
export const wasm_shamir_combine_codes_json: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_shamir_combine_hex_json: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_shamir_decode_share_code: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_shamir_encode_share_code: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_shamir_share_commitment: (
  a: number,
  b: number,
) => [number, number, number, number];
export const wasm_shamir_split_json: (
  a: number,
  b: number,
  c: number,
  d: number,
) => [number, number, number, number];
export const wasm_sig_sign: (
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
export const wasm_sig_verify_json: (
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
export const wasmkemkeypair_public_blob: (a: number) => [number, number];
export const wasmkemkeypair_recipient_id: (a: number) => [number, number];
export const wasmkemkeypair_secret_blob: (a: number) => [number, number];
export const wasmsigningkeypair_key_id: (a: number) => [number, number];
export const wasmsigningkeypair_signing_blob: (a: number) => [number, number];
export const wasmsigningkeypair_verification_blob: (
  a: number,
) => [number, number];
export const __wbindgen_exn_store: (a: number) => void;
export const __externref_table_alloc: () => number;
export const __wbindgen_externrefs: WebAssembly.Table;
export const __externref_table_dealloc: (a: number) => void;
export const __wbindgen_malloc: (a: number, b: number) => number;
export const __wbindgen_free: (a: number, b: number, c: number) => void;
export const __wbindgen_realloc: (
  a: number,
  b: number,
  c: number,
  d: number,
) => number;
export const __wbindgen_start: () => void;
