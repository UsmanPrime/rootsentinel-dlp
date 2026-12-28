import { ApiError } from "../api";

const messages: Record<string, string> = {
  INVALID_CREDENTIALS: "The username or password is incorrect.",
  AUTHENTICATION_REQUIRED: "Your session has ended. Sign in again to continue.",
  FORBIDDEN: "Your role does not have permission for this operation.",
  NOT_FOUND:
    "This record is unavailable or you do not have permission to view it.",
  PUBLIC_DEMO_NOT_READY:
    "Public demonstration access is not enabled. Use the configured local application.",
  INPUT_TOO_LARGE: "Choose a file no larger than 10 MiB.",
  INVALID_REQUEST: "Check the entered values and try again.",
  INCOMPLETE_UPLOAD: "The upload was interrupted. No release was authorized.",
  TRANSFER_STALE:
    "Policy or registry data changed. Submit a new transfer for evaluation.",
  TRANSFER_EXPIRED: "The release window expired. Submit a new transfer.",
  TRANSFER_NOT_ALLOWED:
    "This transfer cannot be released. Its current state is enforced by the server.",
  RECEIPT_UNAVAILABLE: "Transfer receipts are unavailable on this server.",
  RECEIPT_NOT_RECORDED: "There is no recorded outcome available for download.",
  RECEIPT_EVIDENCE_INVALID:
    "The recorded transfer evidence could not be verified.",
  RECEIPT_CAPACITY: "Another receipt is being checked. Try again shortly.",
  RECEIPT_TOO_LARGE: "Choose a receipt up to 4 KiB.",
  IDEMPOTENCY_CONFLICT:
    "This retry key belongs to different bytes. Start a new submission.",
  DUPLICATE_ASSET_LABEL:
    "An asset already uses that label. Open it to add a new version.",
  DUPLICATE_ASSET_VERSION:
    "These exact bytes are already registered for this asset.",
  ASSET_VERSION_CONFLICT:
    "The asset changed or was retired. Refresh before adding a version.",
  ASSET_CONTENT_MISMATCH:
    "The supplied file differs from the registered version. Choose its original bytes.",
  SYNTHETIC_ASSET_IMMUTABLE:
    "The public demonstration seed has a fixed version.",
  WINNOWING_REGISTRY_LIMIT:
    "The asset or registry has reached its winnowing fingerprint quota.",
  WINNOWING_BACKFILL_REQUIRED:
    "Complete winnowing fingerprints for every active asset before selecting this policy.",
  VISITOR_FIXTURES_UNAVAILABLE:
    "The public demonstration fixtures are unavailable.",
  SOURCE_UNINDEXED_CONFIRMATION_REQUIRED:
    "The number of assets without a source profile is not confirmed or has changed. Review it and confirm again.",
  SOURCE_BACKFILL_REQUIRED:
    "Complete the source profile of every asset that already had one before selecting this policy.",
  ENTERPRISE_POLICY_DISABLED:
    "This server does not offer the additional rule sets. Select another rule set.",
  POLICY_VERSION_CONFLICT:
    "The policy changed while you were editing. Refresh and review the active version.",
  INCIDENT_VERSION_CONFLICT:
    "Another investigator updated this incident. Refresh before trying again.",
  EMPTY_PROTECTED_ASSET:
    "Empty files can be scanned, but cannot be registered as protected assets.",
  VISITOR_SESSION_ENDED:
    "Your visitor session has ended. Start a new one to keep exploring.",
  VISITOR_RATE_LIMIT:
    "Too many visitor sessions were started from your network recently. Try again later, or sign in with an account.",
  VISITOR_CAPACITY:
    "The demonstration is at its limit of simultaneous visitors. Try again in a few minutes.",
  VISITOR_DAILY_CAP:
    "Today's visitor sessions are used up. Try again tomorrow, or sign in with an account.",
  VISITOR_AUDIT_BUDGET:
    "The visitor sandbox is paused to protect the shared audit log. Sign in with an account, or try again later.",
  VISITOR_SCAN_CAP:
    "This visitor session has used all of its scans. Start a new session to continue.",
  VISITOR_RELEASE_CAP:
    "This visitor session has used all of its release attempts. Start a new session to continue.",
  CANARY_LIMIT:
    "The limit of registered canary tokens is reached. Revoked canaries count toward it.",
  RESOLUTION_REQUIRED:
    "Enter a resolution reason before closing this incident.",
};
export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (messages[error.code]) return messages[error.code];
    if (error.status === 401) return messages.AUTHENTICATION_REQUIRED;
    if (error.status === 403)
      return "Access was denied. Refresh your session and confirm you are using the configured local origin.";
    if (error.status === 429)
      return "The request limit was reached. Wait before trying again.";
    if (error.status === 503)
      return "The service cannot safely complete this operation. No release is confirmed. Check the backend and refresh the record.";
    return "The request could not be completed. Refresh the record and try again.";
  }
  return "Unable to reach the service. Check your connection and the local backend, then try again.";
}

export const reasonText: Record<string, string> = {
  CANARY_TOKEN_MATCHED:
    "The content contains a registered canary token, a confirmed leak signal. It is always blocked.",
  EXACT_PROTECTED_FILE:
    "The entire file matches registered protected bytes, regardless of its name.",
  BLOCK_THRESHOLD_MET:
    "Matching bytes for a protected asset meet the active policy threshold.",
  CDC_THRESHOLD_MET:
    "Content-defined chunks shared with a protected asset meet the active policy threshold.",
  WINNOWING_THRESHOLD_MET:
    "At least four distinct fingerprints for one protected version meet the covered-byte threshold.",
  WINNOWING_LIMIT:
    "The winnowing evaluation reached its work limit. Release is unavailable.",
  WINNOWING_BACKFILL_REQUIRED:
    "The active registry has incomplete winnowing fingerprints. Release is unavailable.",
  NORMALIZED_EXACT_PROTECTED_FILE:
    "A normalized text view exactly matches registered protected bytes.",
  NORMALIZED_BLOCK_THRESHOLD_MET:
    "Fixed blocks in one normalized text view met the policy threshold.",
  NORMALIZED_CDC_THRESHOLD_MET:
    "Content-defined chunks in one normalized text view met the policy threshold.",
  NORMALIZATION_LIMIT:
    "Text normalization reached its processing or evidence limit. Release is unavailable.",
  NORMALIZATION_INVALID_TEXT:
    "The upload begins with a UTF-16 byte order mark and contains an invalid sequence. Release is unavailable.",
  DECODED_EXACT_PROTECTED_FILE:
    "The decoded upload exactly matches registered protected bytes.",
  DECODED_BLOCK_THRESHOLD_MET:
    "Fixed blocks in the decoded upload met the policy threshold.",
  DECODED_CDC_THRESHOLD_MET:
    "Content-defined chunks in the decoded upload met the policy threshold.",
  DECODING_LIMIT:
    "Whole-input decoding reached its processing or evidence limit. Release is unavailable.",
  ZIP_EXACT_PROTECTED_FILE:
    "One ZIP entry exactly matches registered protected bytes.",
  ZIP_BLOCK_THRESHOLD_MET:
    "Fixed blocks in one ZIP entry met the policy threshold.",
  ZIP_CDC_THRESHOLD_MET:
    "Content-defined chunks in one ZIP entry met the policy threshold.",
  ZIP_LIMIT:
    "ZIP inspection reached a size, expansion, or evidence limit. Release is unavailable.",
  ZIP_INVALID:
    "The ZIP structure, compressed data, or checksum could not be verified. Release is unavailable.",
  ZIP_UNSUPPORTED:
    "The ZIP uses an unsupported method or structure. Release is unavailable.",
  ZIP_UNSAFE_ENTRY:
    "The ZIP contains an unsafe or nested entry. Release is unavailable.",
  INSPECTION_EXACT_PROTECTED_FILE:
    "One inspected view exactly matches registered protected bytes.",
  INSPECTION_MALFORMED:
    "A recognized transformation or archive is malformed. Release is unavailable.",
  INSPECTION_INCOMPLETE:
    "Required inspection could not resolve the input. Release is unavailable.",
  INSPECTION_EXHAUSTED:
    "Required inspection reached its resource limit. Release is unavailable.",
  INSPECTION_UNSUPPORTED:
    "This format or archive member requires unsupported inspection. Release is unavailable.",
  INSPECTION_ENCRYPTED:
    "Encrypted content could not be inspected. Release is unavailable.",
  INSPECTION_BLOCK_THRESHOLD_MET:
    "Fixed blocks in one inspected view met the policy threshold.",
  INSPECTION_CDC_THRESHOLD_MET:
    "Content-defined chunks in one inspected view met the policy threshold.",
  INSPECTION_WINNOWING_THRESHOLD_MET:
    "The text of a document shares at least four fingerprints with one protected version and meets the covered-byte threshold.",
  SOURCE_INSPECTION_MALFORMED:
    "The Python source could not be parsed, so it was not compared. Release is unavailable.",
  SOURCE_INSPECTION_EXHAUSTED:
    "The Python source is too large or too deeply nested to compare. Release is unavailable.",
  DOCUMENT_MALFORMED:
    "The document is damaged or has an unexpected structure. Release is unavailable.",
  DOCUMENT_UNSUPPORTED:
    "The document holds content that the reader cannot account for. Release is unavailable.",
  DOCUMENT_INCOMPLETE:
    "The document could not be read completely. Release is unavailable.",
  DOCUMENT_EXHAUSTED:
    "Reading the document reached a limit. Release is unavailable.",
  DOCUMENT_ENCRYPTED:
    "The document is encrypted and could not be read. Release is unavailable.",
  DOCUMENT_UNAVAILABLE:
    "The document reader is not available. Release is unavailable.",
  SOURCE_FINGERPRINT_MATCH:
    "Distinct Python fingerprints and token coverage met the policy thresholds for a protected version.",
  SOURCE_BACKFILL_REQUIRED:
    "A current protected source version requires fingerprint backfill. Release is unavailable.",
  RESCAN_LIMIT_EXCEEDED:
    "The base64 content was larger than the decoder's bound, so the file could not be fully checked. It is blocked, never allowed.",
  NO_QUALIFYING_MATCH:
    "No match met the blocking policy. Content in other encodings, or compressed or encrypted, can evade matching.",
  RELEASE_WINDOW_EXPIRED: "The snapshot retention window has expired.",
  REVISIONS_CHANGED: "The policy or registry changed after this evaluation.",
  SERVER_SEND_COMPLETED:
    "The server finished sending. Recipient storage is not confirmed.",
  DELIVERY_NOT_CONFIRMED:
    "Delivery could not be confirmed. A retry requires a new transfer.",
};

export function bytes(size: number) {
  return size < 1024
    ? `${size} B`
    : size < 1048576
      ? `${(size / 1024).toFixed(1)} KiB`
      : `${(size / 1048576).toFixed(1)} MiB`;
}
export function date(value: string) {
  return (
    new Intl.DateTimeFormat("en", {
      dateStyle: "medium",
      timeStyle: "short",
      timeZone: "UTC",
    }).format(new Date(value)) + " UTC"
  );
}
export function short(value: string) {
  return value.slice(0, 8);
}
