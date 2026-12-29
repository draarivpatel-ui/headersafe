import {
  CODE,
  HeaderSafeError,
  buildSecurityHeaders,
  applySecurityHeaders,
  applyHeaderRecord,
  toFetchHeaders,
  fromFetchHeaders,
  withSecurityHeaders
} from './index.js';

export {
  CODE,
  HeaderSafeError,
  buildSecurityHeaders,
  applySecurityHeaders,
  applyHeaderRecord,
  toFetchHeaders,
  fromFetchHeaders,
  withSecurityHeaders
};

declare const headers: Readonly<{
  CODE: typeof CODE;
  HeaderSafeError: typeof HeaderSafeError;
  buildSecurityHeaders: typeof buildSecurityHeaders;
  applySecurityHeaders: typeof applySecurityHeaders;
  applyHeaderRecord: typeof applyHeaderRecord;
  toFetchHeaders: typeof toFetchHeaders;
  fromFetchHeaders: typeof fromFetchHeaders;
  withSecurityHeaders: typeof withSecurityHeaders;
}>;

export default headers;
