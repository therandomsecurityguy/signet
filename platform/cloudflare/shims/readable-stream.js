// Workers shim for `readable-stream`.
//
// readable-stream v4 ships its own userland stream implementation whose
// primordials module redefines `Symbol(nodejs.util.promisify.custom)`.
// Workerd's node:util already defines that property, so loading the userland
// build throws ("Cannot redefine property"). readable-stream's own node entry
// delegates to node:stream when READABLE_STREAM=disable — this lane goes
// straight there: n3 (Transform), rdf-dataset-ext (finished) and friends use
// the standard surface, which workerd's node:stream implements.
//
// Plain JS on purpose: `require('readable-stream')` chains are loaded by the
// runtime's CJS/ESM shim without a TypeScript transform.
import * as stream from 'node:stream';

export const {
  _isUint8Array,
  _uint8ArrayToBuffer,
  addAbortSignal,
  compose,
  destroy,
  Duplex,
  finished,
  isDisturbed,
  isErrored,
  isReadable,
  PassThrough,
  pipeline,
  Readable,
  Stream,
  Transform,
  Writable,
} = stream;

// readable-stream mirrors the full module as `default` for default imports.
export default stream;
