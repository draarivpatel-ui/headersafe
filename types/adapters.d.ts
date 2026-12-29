import {
  CODE,
  HeaderSafeError,
  isNodeResponse,
  isFetchHeaders,
  applyHeaderRecord,
  toFetchHeaders,
  fromFetchHeaders,
  withSecurityHeaders
} from './index.js';

export {
  CODE,
  HeaderSafeError,
  isNodeResponse,
  isFetchHeaders,
  applyHeaderRecord,
  toFetchHeaders,
  fromFetchHeaders,
  withSecurityHeaders
};

declare const adapters: Readonly<{
  CODE: typeof CODE;
  HeaderSafeError: typeof HeaderSafeError;
  isNodeResponse: typeof isNodeResponse;
  isFetchHeaders: typeof isFetchHeaders;
  applyHeaderRecord: typeof applyHeaderRecord;
  toFetchHeaders: typeof toFetchHeaders;
  fromFetchHeaders: typeof fromFetchHeaders;
  withSecurityHeaders: typeof withSecurityHeaders;
}>;

export default adapters;
