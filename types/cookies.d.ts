import {
  CODE,
  HeaderSafeError,
  serializeSafeCookie,
  parseSetCookie,
  auditSetCookie
} from './index.js';

export {
  CODE,
  HeaderSafeError,
  serializeSafeCookie,
  parseSetCookie,
  auditSetCookie
};

declare const cookies: Readonly<{
  CODE: typeof CODE;
  HeaderSafeError: typeof HeaderSafeError;
  serializeSafeCookie: typeof serializeSafeCookie;
  parseSetCookie: typeof parseSetCookie;
  auditSetCookie: typeof auditSetCookie;
}>;

export default cookies;
