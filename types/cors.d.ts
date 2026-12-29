import {
  CODE,
  HeaderSafeError,
  assertSafeHeaderName,
  assertSafeHeaderValue,
  mergeVary,
  createCorsPolicy,
  validateCorsOrigin,
  applyHeaderRecord
} from './index.js';

export {
  CODE,
  HeaderSafeError,
  assertSafeHeaderName,
  assertSafeHeaderValue,
  mergeVary,
  createCorsPolicy,
  validateCorsOrigin,
  applyHeaderRecord
};

declare const cors: Readonly<{
  CODE: typeof CODE;
  HeaderSafeError: typeof HeaderSafeError;
  assertSafeHeaderName: typeof assertSafeHeaderName;
  assertSafeHeaderValue: typeof assertSafeHeaderValue;
  mergeVary: typeof mergeVary;
  createCorsPolicy: typeof createCorsPolicy;
  validateCorsOrigin: typeof validateCorsOrigin;
  applyHeaderRecord: typeof applyHeaderRecord;
}>;

export default cors;
