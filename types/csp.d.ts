import {
  CODE,
  HeaderSafeError,
  assertSafeHeaderName,
  assertSafeHeaderValue,
  hasCrlf,
  buildCsp,
  parseCsp,
  auditCsp,
  generateNonce
} from './index.js';

export {
  CODE,
  HeaderSafeError,
  assertSafeHeaderName,
  assertSafeHeaderValue,
  hasCrlf,
  buildCsp,
  parseCsp,
  auditCsp,
  generateNonce
};

declare const csp: Readonly<{
  CODE: typeof CODE;
  HeaderSafeError: typeof HeaderSafeError;
  assertSafeHeaderName: typeof assertSafeHeaderName;
  assertSafeHeaderValue: typeof assertSafeHeaderValue;
  hasCrlf: typeof hasCrlf;
  buildCsp: typeof buildCsp;
  parseCsp: typeof parseCsp;
  auditCsp: typeof auditCsp;
  generateNonce: typeof generateNonce;
}>;

export default csp;
