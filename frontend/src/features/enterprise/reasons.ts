/** What a refused request means and what to do next, by the code that the service sends. */
const byCode: Record<string, string> = {
  CHANGES_SINCE_PROPOSAL:
    "Something that this approval would cover changed after the proposal was made. Reject it and make a new proposal.",
  CHANGES_NOT_SEEN: "Something changed after this page was loaded.",
  POLICY_STALE:
    "The release policy changed after this proposal was made. Make a new proposal.",
  POLICY_PROPOSAL_CLOSED:
    "This proposal has expired or was already decided. Make a new proposal.",
  POLICY_SELF_APPROVAL: "Another administrator has to decide your proposal.",
  POLICY_PROPOSAL_LIMIT:
    "You have too many open proposals of this kind. Another administrator has to decide them, or wait until they expire.",
  HOLD_RELEASE_BEFORE_ASSET_RETIREMENT:
    "Put delivery on hold before you retire a protected file. Two administrators have to agree to the hold.",
  HOLD_RELEASE_BEFORE_PROFILE_CHANGE:
    "Put delivery on hold before you change how files are inspected. Two administrators have to agree to the hold.",
  MEMBERSHIP_CHANGE_REFUSED:
    "You cannot remove your own administrator role or disable yourself.",
  REGISTRY_REVISION_CONFLICT:
    "The registry changed since this page was loaded. Refresh and try again.",
  INCIDENT_REVISION_CONFLICT:
    "Someone else changed this incident. Refresh and try again.",
  INCIDENT_TRANSITION_REFUSED:
    "The incident cannot move to that state from its current one.",
  INCIDENT_ESCALATION_PENDING:
    "An administrator has to clear the escalation before the incident can be resolved.",
  INCIDENT_ASSIGNEE_INVALID:
    "That person cannot investigate incidents in this organization.",
  HISTORY_VERSION_UNAVAILABLE:
    "That archived version does not match the current protected file.",
  HISTORY_PROFILE_CONFLICT:
    "Another archived version is already selected for this asset.",
  HISTORY_PROFILE_UNREADY:
    "The archive does not hold everything that matching needs for this version.",
  TENANT_ASSET_LIMIT: "The registry of protected files is full.",
  EMPTY_PROTECTED_ASSET: "An empty file cannot be protected.",
  EMPTY_TENANT_TRANSFER: "An empty file cannot be transferred.",
  JOB_MEMBER_LIMIT:
    "You have too many scans waiting. Wait until some finish, or cancel one.",
  JOB_ADMISSION_LIMIT:
    "The organization has too many scans waiting. Try again when some have finished.",
  TENANT_TRANSFER_CAPACITY:
    "Too many transfers are open. They close a few minutes after they were submitted.",
  TRANSFER_MEMBER_LIMIT:
    "You have too many open transfers. Release one, or wait a few minutes until they close.",
  UPLOAD_IN_PROGRESS:
    "Another upload of yours is still in progress. Wait until it has finished.",
  TENANT_RELEASE_POLICY_HOLD:
    "Delivery is on hold. Two administrators have to agree to enable it.",
  TENANT_RELEASE_INELIGIBLE:
    "This transfer can no longer be released. It was not allowed, it expired, or the policy or registry changed. Submit the file again.",
  TENANT_RELEASE_CONSUMED:
    "This transfer was already used. Submit the file again if it did not arrive.",
  TENANT_RELEASE_CAPACITY:
    "Other deliveries are in progress. Try again in a moment.",
  SCAN_CAPACITY: "Other uploads are in progress. Try again in a moment.",
  CONNECTOR_DELIVERY_REQUIRED:
    "This transfer was handed to a connector, so it cannot be downloaded here.",
  CONNECTOR_UNAVAILABLE:
    "The connector is not enrolled or its credential expired.",
  CONNECTOR_DESTINATION_DENIED:
    "The connector is not set up for that destination.",
  CONNECTOR_REVOKED:
    "A revoked connector cannot be enrolled again. Register a new one.",
  CONNECTOR_INVENTORY_LIMIT: "The connector inventory is full.",
  IDEMPOTENCY_CONFLICT:
    "This submission was already used for something else. Choose the file again.",
  INPUT_TOO_LARGE: "The file is larger than the service accepts.",
  CSRF_INVALID: "This page is out of date. Reload it and try again.",
  WITNESS_UNAVAILABLE:
    "The independent witness did not answer. If you asked for a release, submit the file again.",
  AUDIT_HEAD_INVALID:
    "The release log does not match its signed record. Do not release anything and tell the operator.",
  RELEASE_GRANTS_MISSING:
    "The service is missing a database permission, so it cannot release anything. The operator has to apply the grants file.",
  AUDIT_MAC_UNAVAILABLE:
    "The release log needs a service that is not available. Nothing was released. Tell the operator.",
  AUDIT_MAC_MISSING:
    "The release log does not match its signed record. Do not release anything and tell the operator.",
};

const byStatus: Record<number, string> = {
  403: "Your role does not allow this.",
  404: "Not found in this organization.",
  409: "The current state does not allow this. Refresh and check it.",
  422: "The service refused these values.",
  429: "Too many requests. Wait a minute and try again.",
  503: "A required service is unavailable. Check the transfer before you try again.",
};

const signIn: Record<string, string> = {
  not_a_member:
    "This account is not a member of this organization. Ask an administrator, or sign in with another account.",
  busy: "Too many sign in attempts. Wait a minute and try again.",
  unavailable:
    "Sign in is not available. Try again later or tell the operator.",
  failed: "The sign in did not succeed. Try again.",
};

/** The text for the word that a failed sign in left in the address. Any other word is ignored. */
export function signInReason(search: string): string {
  const word = new URLSearchParams(search).get("sign_in") ?? "";
  return Object.hasOwn(signIn, word) ? signIn[word]! : "";
}

export function reason(status: number, code?: string): string {
  const known = code === undefined ? undefined : byCode[code];
  if (known) return known;
  const text = byStatus[status] ?? `Request failed (${status}).`;
  // An unknown code still helps whoever is asked for support.
  return code ? `${text} (${code})` : text;
}
