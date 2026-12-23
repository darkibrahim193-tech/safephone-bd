# Organization Administration

Create an organization (creator becomes owner), invite members by
username + role. Invitations use single-use tokens stored only as
SHA-256 hashes, expire (default 72h, max 720h), must be accepted
by the invited username, and are handed over locally by the admin
— never emailed (no backend). Teams and project membership are
managed by members with `teams:manage` / `projects:manage`;
only organization members can be added. Role changes, suspension,
removal and membership history are recorded; sensitive grants can
require approval (separation of duties: requester ≠ approver).
Access reviews snapshot members (optionally privileged-only);
revoking an item removes the membership. Dormant members are
detected from real `lastActiveAt` records. Break-glass access is
requested by the user, approved by another authorized member, and
auto-expires (max 72h) with audit entries.
