# Plugin host API permissions

Plugins request existing administrator API scopes through the SDK manifest's
`host_api_permissions.required` and `host_api_permissions.optional` arrays.
These describe access the plugin requests from Silo. Capability declarations
still describe services the plugin provides. This feature does not change event
subscription access or create a sandbox for trusted native plugin processes.

The server owns permission meanings and checks. This version accepts only the
administrator audience of the existing API key scope catalog. It does not grant
user-profile scopes under the approving administrator's personal profile.
Unknown required permissions prevent approval; unknown optional permissions are
shown as unsupported and never granted. Empty approval never creates an API key:
an ordinary key with empty scopes has full owner access.

## Authority and authentication

An explicit administrator approval creates a managed API key belonging to that
enabled administrator and associates it with one plugin installation. The scope
allowlist narrows that account's authority. Disabling, deleting, or demoting the
owner invalidates the corresponding authority; another administrator can approve
the installation again. This is not an independent service-account role.

`plugin_permission_grants` holds the requested and approved scopes, review
revision, approval attribution, and encrypted managed credential. Bearer material
is available only through the SDK `HostAPICredentials` service. The host stamps
the installation ID, installed package path, and runtime generation on that
broker connection. Credential retrieval holds a share lock on the installation
while reading its grant, so a process from an earlier package cannot fetch the
replacement's credential during activation. Configuration test processes retain
separate temporary process IDs. Only tests whose settings match the saved
configuration (including declared form defaults) receive the installed package's
ID, path, and runtime generation for credential access. Changing any setting,
typing a secret, or explicitly clearing one leaves the test unbound, following
the same saved-settings boundary as stored configuration secrets. This rule also
applies when the plugin declares no secret fields. Bound tests can use only that
enabled installation's current approved grant; disabled installations and unbound
or stale processes receive no credential. The host supplies the API listener's
loopback URL.

Every API key authentication checks the durable active grant and installation
enablement. API-key metadata reads used by socket authority checks apply the same
restriction. Cached tokens therefore stop working across API instances on disable,
revocation, or activation of a newly approved credential without depending on
lifecycle event delivery. Plugins must resolve credentials through the SDK broker
for each request, rather than retaining a bearer token for the process lifetime.
Changing current approval intentionally leaves the installed process running and
allows it to retrieve its newly approved scopes. Runtime generation fences
package replacements, not changes in consent. Updates that retain the credential
enforce its current, possibly reduced scopes. Existing account role, object policy,
and delegated-actor checks still apply. Native API
claims and audit records identify the plugin installation in addition to the key
owner and delegated user.

## Installation, updates, and revocation

A new installation requiring permissions is stored disabled. Approval records
its required scopes and the administrator's selected optional scopes. Enabling
is a separate action, refused until required permissions have a usable grant.
New optional permissions are denied until selected; declining them does not
prevent activation.

A replacement requesting additional required permissions does not replace the
active package. The package transaction records a pending proposal naming the
inspected version, SHA-256 of the entire archive, and requested scopes. The
executable checksum alone cannot identify a package whose manifest or assets
changed. Review and approval
are guarded against the current representation inside the installation lock.
A changed proposal invalidates an older review. Automatic updates record a held
proposal as available and notify administrator views. Repeated checks may skip
an unchanged, already inspected binary download while it waits for consent,
using the catalog download digest stored separately from the reviewed archive
checksum. Legacy archives without a trusted complete-download digest are still
inspected; version equality alone never identifies a held package.

Environment provisioning keeps its declaration transaction atomic. If an update
requires approval, the configuration transaction rolls back. A separate guarded
transaction persists only review proposals, after rechecking writer authority,
the restore hold, and the exact installed release used during preparation. The
next reconcile retries the approved candidate.

Approval of a pending proposal prepares a new managed credential, but its key
cannot authenticate: authentication requires the active key association. A later
update request must match the approved version and checksum. Activation switches
the package, scopes, and credential atomically, deletes the previous key, and
transfers the new approval attribution. The old process keeps its original
permissions until activation. New proposals discard earlier pending approvals.

An update requesting fewer permissions intersects the existing approved scopes
with its declaration in the same package transaction. Removed scopes stop working
immediately, and the API key's configuration revision invalidates older socket
authority. If no scopes remain, the credential is deleted. New optional scopes
do not enter that intersection.

Disabling suspends authentication while preserving consent. Re-enabling restores
only the still-approved permissions. Explicit revocation deletes active and
pending credentials and clears approval; it requires fresh administrator approval
to restore access. Revocation leaves the installation and its task bindings enabled:
jobs may still run, but Silo API requests using revoked permissions are denied.
Plugins whose active required permissions lack a usable grant
are excluded from user navigation and settings; admin management keeps the
installation but marks its routes non-navigable. A held update does not hide the
approved running package, and optional permissions do not gate navigation.
Uninstalling cascades deletion of managed keys and grants.
Approval, revocation, and administrator-triggered scope changes record domain
audit entries with safe scope and credential identifiers, never bearer material.
Unattended changes retain the existing plugin update reporting; they have no
administrator request audit context.

## Recovery

Grants and credentials live in PostgreSQL, so restarting an API process preserves
approval. Lifecycle notifications and periodic reconciliation update process state;
authentication does not use that cache as authority.

Full restore carries live grants and live credentials alongside the live plugin
release and archive for matching installation identities. Revoked backup grants
are not resurrected. A separate restore carries no live credentials. A restore
with no matching approving account keeps the live grant or revocation record,
clears that descriptive attribution, and drops credentials whose owner is absent.
A restore into a schema predating installation-bound keys drops those keys
instead of converting them into personal keys. Startup initializes missing or pre-feature
grant records from the installed manifest without approving them, and disables
installations with unapproved required permissions. Unreadable encrypted keys
require fresh approval.
