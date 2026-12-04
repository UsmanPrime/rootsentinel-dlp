# Canary tokens

A canary token is a unique marker that you plant in a decoy document. The marker has no meaning anywhere else, so a
scan that finds it in outgoing content is a confirmed leak signal, not a similarity score. Under policy rule set
`rs-policy-v3` such a scan is always blocked.

Canary tokens detect plain text only. They are one more control inside the gateway's scope, which is files submitted to
the gateway. They say nothing about USB, email, the clipboard or anything else on the host.

## User guide

Who can do what: an administrator creates and revokes canaries. An analyst can read the list. An employee and a visitor
cannot see the page, and the interface hides its link. The server enforces this; the link is only a convenience.

1. **Make sure rule set `rs-policy-v3` is active.** On the Policies page the active version shows its rule set. On the
   hosted demo it is activated at start. Elsewhere an administrator creates a policy version and chooses
   `rs-policy-v3`. Until it is active, canaries are stored but never checked.
2. **Create a canary.** Open Canary Tokens and choose Create canary. Enter a label of 1 to 64 letters, digits, dots,
   dashes or underscores. The label appears in the audit trail, so it must not be sensitive. A label that contains
   `RSC1`, in any case, is refused.
3. **Save the token or the decoy.** The next dialog shows the token and a plain-text decoy document that has the token
   embedded. This is the only time either is shown. They are not stored and cannot be fetched again. Copy the token or
   download the decoy, then choose Done.
4. **Plant the decoy.** Put the decoy where a leak would find it: a file share, a folder that should never be copied, a
   test dataset. The text is generic finance worksheet content with a document reference line that holds the token.
5. **Watch for blocks.** A transfer or scan that contains the token is blocked with the reason
   `CANARY_TOKEN_MATCHED`. The transfer opens an incident with severity HIGH. The scan result says that a canary was
   found and how many times, and never shows the token.
6. **Revoke when done.** Choose Revoke and confirm. A revoked canary stops matching, immediately, and cannot be
   reactivated. A token that was seen once, for example in a log or a screenshot, should be revoked and replaced.

The interface also offers a synthetic canary sample in the Transfer Gateway input list. It is a public test token that is
registered on the hosted demo as the synthetic canary, so a visitor can watch the rule work without any real token.

## What is stored and what is shown

| Item | Stored | Shown or returned |
|---|---|---|
| The token | Never | Once, in the response that creates it. Never logged, audited or returned again |
| `SHA-256(b"rootsentinel-canary-v1\x00" + token)` | Yes, in `canary_tokens.token_hash` | Never. The list route omits it, and evidence never holds it |
| Label, creator, creation time, revocation time | Yes | The list route returns id, label, created, revoked and `synthetic` |
| Audit events `CANARY_CREATED` and `CANARY_REVOKED` | Yes, in the chain | The canary id (as the resource) and the label only |
| Scan evidence of a match | Yes, with the scan | The canary id, how many times it was found and the byte offsets of the first 100 |
| The decision event of a canary block | Yes, in the chain | The usual fields and `reason: CANARY_TOKEN_MATCHED`, so the fact that a canary fired is covered by the HMAC chain |

## How it behaves

* The whole content is searched, so a token cannot hide by falling across a chunk boundary.
* Visitor scans match only the synthetic canary. A visitor cannot tell whether a real token is registered.
* The rule ignores the partial matching switch and every threshold. No role has a bypass. A canary block never delivers
  and cannot be released.
* A scan writes no extra audit event for a canary. A blocked transfer writes the same events as any other block.
* Up to 200 canaries can be registered, revoked ones included. Creating more answers `CANARY_LIMIT` (409).

## Limitations

The rule searches for whole active tokens in the original bytes and the views
supported by the selected policy.

| Evasion | Why it is not caught |
|---|---|
| Text and other encodings | V6 checks supported BOM-marked UTF-16 and canonical whole-input hex or Base32. Other encodings remain outside coverage |
| Compressed or archived content | V6 checks bounded stored or deflated ZIP entries. Unsupported archives can refuse release without a canary detection |
| Base64 | Found under rule set `rs-policy-v4`, which decodes it to two levels (see [detection](detection-spec.md#base64-decode-layer-rs-policy-v4)). Not found under `rs-policy-v3` |
| A token that was retyped or altered | One changed character is a different token, and a different token has a different hash |
| Screenshots, photographs or scanned pages | There is no text extraction. OCR is not part of the product |
| A token seen once | A canary is a tripwire. Once the token is known to someone who should not know it, that person can leave it out of a copy. Revoke and replace |
| A token split by the sender into pieces that are joined later | Only whole tokens are found |
| A policy earlier than `rs-policy-v3` | The check begins in v3. Later rules keep it and extend supported views |

A canary match says that the token was present in submitted content. It does not say who put it there or why.

## Related documents

[Policy rule sets](policy-spec.md#rs-policy-v3), [API](api.md#canary-token-routes), [threat model](threat-model.md#canary-tokens-delta),
[database](database.md), [detection](detection-spec.md).
