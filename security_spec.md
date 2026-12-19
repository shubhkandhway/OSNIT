# OSINTX Firestore Security Specification

## Data Invariants
1. **User Isolation (PII Protection)**: `/users/{userId}` documents contain account email PII and may only be read, created, or updated by `request.auth.uid == userId` with `email_verified == true` on writes. List queries on `/users` are denied.
2. **Investigation Ownership & Integrity**: Every `/investigations/{investigationId}` record must be owned by `request.auth.uid` (`ownerId == request.auth.uid`), have valid bounded strings/numbers/enums, use server timestamps (`request.time`) for `createdAt`/`updatedAt`, and preserve immutable fields (`id`, `ownerId`, `target`, `targetType`, `createdAt`) on update.
3. **Master Gate for Notes Subcollection**: `/investigations/{investigationId}/notes/{noteId}` enforces parent existence and ownership via `get(/databases/$(database)/documents/investigations/$(investigationId)).data.ownerId == request.auth.uid`, plus strict payload validation and immutable fields.
4. **No Blanket Reads or Client Delegation**: Every `allow list` rule validates `resource.data.ownerId == request.auth.uid` directly in the rule.
5. **Correlation Case Isolation & Bounds**: `/correlations/{correlationId}` enforces `ownerId == request.auth.uid`, `email_verified == true` on writes, bounded array sizes (`nodes <= 150`, `edges <= 250`, `seedTargets <= 15`), and immutable `id`/`ownerId`/`createdAt` fields.

## Dirty Dozen Payloads (Must Return PERMISSION_DENIED)
1. **Unauthenticated read on `/investigations/inv-1`**: `auth = null`.
2. **Cross-user read on `/users/other-uid`**: `auth.uid = "user-a"`, path `user-b`.
3. **Unverified email write on `/investigations/inv-1`**: `auth.token.email_verified = false`.
4. **Owner spoofing on create**: `ownerId = "victim-uid"` while `auth.uid = "attacker-uid"`.
5. **Shadow field injection**: Including `isAdmin: true` or `verifiedBypass: true` in `/users` or `/investigations`.
6. **Role escalation on `/users/{uid}`**: Setting `role: "admin"` instead of `"analyst"`.
7. **ID poisoning on path variable**: Document ID containing invalid characters or length > 128 (`"a".repeat(200)`).
8. **Client timestamp forgery**: Setting `createdAt` to a past timestamp instead of `request.time`.
9. **Oversized summary / DoW payload**: `summary` string exceeding 4000 characters or `indicatorLabels` > 25 items.
10. **Immutable field mutation on update**: Attempting to change `ownerId`, `targetType`, or `createdAt` on `/investigations/{id}`.
11. **Orphaned note write**: Creating `/investigations/nonexistent-id/notes/note-1` where parent investigation does not exist.
12. **Cross-owner note write**: Creating a note under another user's investigation (`parent.ownerId != auth.uid`).
