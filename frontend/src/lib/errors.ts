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
