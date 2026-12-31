=========
Admin API
=========

*REST API for server management, users, audit, EAB, and more*

The Admin API provides a REST interface for managing the ACMEEH server. It is
optional and must be explicitly enabled in the configuration. The API supports
user management, audit logging, EAB credential management, identifier allowlists,
CSR profiles, certificate operations, notification management, CRL rebuilds, and
maintenance mode.


Admin Client
------------

``acmeeh-admin`` is the official Python client library and CLI for interacting with
the Admin API. Install it from `PyPI <https://pypi.org/project/acmeeh-admin/>`_:

.. code-block:: bash

   pip install acmeeh-admin

The package provides:

- **Python library** --- programmatic access via ``AcmeehAdminClient`` for automation and scripting.
- **CLI** --- the ``acmeeh-admin`` command-line tool for operators (user management, audit export, certificate search, EAB provisioning, maintenance mode, and more).

For full documentation and source code, see the
`acmeeh-admin repository <https://github.com/miichoow/ACMEEH-admin>`_.


Enabling the Admin API
----------------------

Add the following to your configuration file to enable the Admin API:

.. code-block:: yaml

   admin_api:
     enabled: true
     base_path: /api
     token_secret: ${ADMIN_TOKEN_SECRET}
     token_expiry_seconds: 3600

.. danger::
   **Security**

   The ``token_secret`` is used to sign JWT bearer tokens. Use a strong, random value
   (at least 32 characters) and keep it secret. The Admin API should be exposed only on
   internal or management networks, never on the public internet.


Creating the Initial Admin User
-------------------------------

Use the CLI to create the first admin user before starting the server:

.. code-block:: bash

   PYTHONPATH=src python -m acmeeh -c config.yaml admin create-user \
       --username admin --email admin@example.com --role admin

This prints a generated password to stdout. Store it securely, because it cannot be retrieved
later. If it is lost, ask another administrator to reset it
(``POST /api/users/{user_id}/reset-password``). When there is no other administrator, run this on
the server:

.. code-block:: bash

   PYTHONPATH=src python -m acmeeh -c config.yaml admin reset-password --username admin

The command prints the new password to stdout and invalidates the tokens of that user. It does not
enable a disabled user, and a login lockout still has to run out.


Authentication
--------------

All Admin API endpoints (except ``POST /api/auth/login``) require a bearer token in the
``Authorization`` header. Obtain a token by logging in, then include it in subsequent requests:

.. code-block:: bash

   curl -H "Authorization: Bearer eyJ..." https://acme.example.com/api/users

Tokens expire after the configured ``token_expiry_seconds`` (default: 3600 seconds).
When a token expires, the server responds with ``401 Unauthorized`` and you must log in again.

**POST** ``/api/auth/login``

Authenticate with username and password to receive a bearer token. No authentication required.
Rate limited per IP address and username to prevent brute-force attacks.

**Request body:**

.. code-block:: json

   {
     "username": "admin",
     "password": "generated-password"
   }

**Response 200:**

.. code-block:: json

   {
     "token": "eyJ...",
     "user": {
       "id": "550e8400-e29b-41d4-a716-446655440000",
       "username": "admin",
       "email": "admin@example.com",
       "role": "admin",
       "enabled": true,
       "created_at": "2025-01-15T10:30:00Z",
       "updated_at": "2025-01-15T10:30:00Z",
       "last_login_at": "2025-06-01T08:15:00Z"
     }
   }

**Error 401:** Invalid username or password.

**Error 429:** Rate limit exceeded. Retry after the interval specified in the ``Retry-After`` header.

**POST** ``/api/auth/logout``

Revoke the current bearer token. Requires authentication.

**Response 200:**

.. code-block:: json

   {
     "status": "logged_out"
   }


**GET** ``/api/login-lockouts``

List the logins that are blocked after too many failed attempts. *admin*

Takes ``limit`` and ``offset`` (see :ref:`admin-optional-pages`).

**Response 200:**

.. code-block:: json

   [
     {"key": "192.0.2.10:jdoe", "remaining_seconds": 641}
   ]

A lockout applies to one user name from one IP address, and ``key`` is the two joined by a colon.
The same user can still log in from another address.

**DELETE** ``/api/login-lockouts/{key}``

Lift a lockout before it runs out and forget the failed attempts behind it. URL-encode the key.
*admin*

.. code-block:: bash

   curl -X DELETE -H "Authorization: Bearer $TOKEN" \
     https://acme.example.com/api/login-lockouts/192.0.2.10%3Ajdoe

**Response:** ``204 No Content``

**Error 404:** no lockout in force for this key.

If the only administrator is locked out, nobody can call this endpoint from that address: log in
from another one, or wait.


Roles
-----

The Admin API uses role-based access control. Each endpoint requires one or more roles:

.. list-table::
   :header-rows: 1

   * - Role
     - Permissions
   * - ``admin``
     - Full access: create/delete users, manage EAB credentials, manage identifier allowlists,
       manage CSR profiles, bulk-revoke certificates, manage notifications, CRL rebuild,
       CA test signing, system status, login lockouts, session revocation, password resets,
       account contacts and revocation, order cancellation, authorization deactivation,
       maintenance mode,
       audit log export
   * - ``auditor``
     - Read-only access: list and view users, view audit logs, list and view certificates,
       list and view CSR profiles, list and view ACME accounts (with redacted JWK),
       list and view ACME orders, list ACME authorizations, view statistics and the CRL status, view current user profile


Pagination
----------

Every list takes a ``limit`` of at most ``admin_api.max_page_size`` (1000 by default). When there
are more results, the response has a ``Link`` header with the URL of the next page. Follow it until
the header is absent.

The URL in the ``Link`` header is built from ``server.external_url`` (plus the
``X-Forwarded-Prefix`` when a reverse proxy sets one), never from the ``Host`` header of the
request, so it stays reachable behind a proxy that does not forward the original host.

Cursor-based pagination
^^^^^^^^^^^^^^^^^^^^^^^

Used by the audit log. The ``Link`` header contains the cursor for the next page:

.. code-block:: text

   Link: <https://acme.example.com/api/audit-log?cursor=eyJ...&limit=50>; rel="next"

Offset-based pagination
^^^^^^^^^^^^^^^^^^^^^^^

Used by all the other lists. Pass ``limit`` and ``offset`` query parameters:

.. code-block:: text

   GET /api/certificates?limit=50&offset=100

Accounts, authorizations, orders, certificates and notifications always come in pages, of
``admin_api.default_page_size`` entries (50) unless you pass a ``limit``.

.. _admin-optional-pages:

Lists paged on request
^^^^^^^^^^^^^^^^^^^^^^

These lists are complete when the request has neither ``limit`` nor ``offset``, because older clients
expect that. Pass one of the two to get pages:

- ``GET /api/login-lockouts``
- ``GET /api/users``
- ``GET /api/eab``
- ``GET /api/eab/{cred_id}/allowed-identifiers``
- ``GET /api/allowed-identifiers``
- ``GET /api/accounts/{account_id}/allowed-identifiers``
- ``GET /api/csr-profiles``

On a server with thousands of entries, always pass a ``limit``.


Users
-----

Manage admin panel users. Users have a role (``admin`` or ``auditor``) and can
be enabled or disabled. Passwords are server-generated and returned only at creation or reset time.

**GET** ``/api/users``

List the admin users, oldest first. *admin, auditor*

Takes ``limit`` and ``offset`` (see :ref:`admin-optional-pages`).

**Response 200:**

.. code-block:: json

   [
     {
       "id": "550e8400-e29b-41d4-a716-446655440000",
       "username": "admin",
       "email": "admin@example.com",
       "role": "admin",
       "enabled": true,
       "created_at": "2025-01-15T10:30:00Z",
       "updated_at": "2025-01-15T10:30:00Z",
       "last_login_at": "2025-06-01T08:15:00Z"
     },
     {
       "id": "660e8400-e29b-41d4-a716-446655440001",
       "username": "auditor1",
       "email": "auditor@example.com",
       "role": "auditor",
       "enabled": true,
       "created_at": "2025-02-01T14:00:00Z",
       "updated_at": "2025-02-01T14:00:00Z",
       "last_login_at": null
     }
   ]

**POST** ``/api/users``

Create a new admin user. A password is auto-generated and returned only in this response.
*admin*

**Request body:**

.. code-block:: json

   {
     "username": "operator",
     "email": "op@example.com",
     "role": "auditor"
   }

**Response 201:**

.. code-block:: json

   {
     "id": "770e8400-e29b-41d4-a716-446655440002",
     "username": "operator",
     "email": "op@example.com",
     "role": "auditor",
     "enabled": true,
     "created_at": "2025-06-15T09:00:00Z",
     "updated_at": "2025-06-15T09:00:00Z",
     "last_login_at": null,
     "password": "a1B2c3D4e5F6g7H8"
   }

.. danger::
   **Important**

   The ``password`` field is only included in the creation response. Store it
   securely, because it cannot be retrieved again. If it is lost, an administrator can
   generate a new one with ``POST /api/users/{user_id}/reset-password``.

**Error 400:** Missing ``username`` or ``email``, or invalid ``role`` value.

**GET** ``/api/users/{user_id}``

Get a specific user by ID. *admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "id": "550e8400-e29b-41d4-a716-446655440000",
     "username": "admin",
     "email": "admin@example.com",
     "role": "admin",
     "enabled": true,
     "created_at": "2025-01-15T10:30:00Z",
     "updated_at": "2025-01-15T10:30:00Z",
     "last_login_at": "2025-06-01T08:15:00Z"
   }

**Error 404:** User not found.

**PATCH** ``/api/users/{user_id}``

Update a user. Supports partial updates --- only include the fields you want to change.
*admin*

**Request body (partial update):**

.. code-block:: json

   {
     "enabled": false
   }

Or change the role:

.. code-block:: json

   {
     "role": "admin"
   }

Or update multiple fields at once:

.. code-block:: json

   {
     "enabled": true,
     "role": "auditor"
   }

``email`` changes the address that receives the messages about the account:

.. code-block:: json

   {
     "email": "operator@example.com"
   }

When notifications are enabled, both the former and the new address get a message about it. The
audit log keeps the two addresses. Existing tokens stay valid.

**Response 200:**

.. code-block:: json

   {
     "id": "770e8400-e29b-41d4-a716-446655440002",
     "username": "operator",
     "email": "op@example.com",
     "role": "auditor",
     "enabled": false,
     "created_at": "2025-06-15T09:00:00Z",
     "updated_at": "2025-06-15T12:30:00Z",
     "last_login_at": null
   }

**Error 400:** a field has an invalid value.

**Error 404:** User not found.

**DELETE** ``/api/users/{user_id}``

Delete a user permanently. *admin*

**Response:** ``204 No Content``

**Error 404:** User not found.

**POST** ``/api/users/{user_id}/revoke-sessions``

Invalidate every token the user holds, for example after a laptop is lost. The account stays
enabled and the password does not change, so reset the password too if it may have leaked. You can
use it on your own account; the token that made the request stops working as well. *admin*

**Response 200:** the user, as returned by ``GET /api/users/{user_id}``.

**Error 404:** User not found.

**POST** ``/api/users/{user_id}/reset-password``

Give a user a new generated password, for someone who lost theirs. The old password and every token
of that user stop working. *admin*

The user gets an e-mail saying that the password was reset, but the new password is not in it. Pass
it on yourself, through a channel you trust. A disabled user stays disabled, and a login lockout
stays in force until it expires or you lift it.

**Response 200:** the user, as returned by ``GET /api/users/{user_id}``, plus ``password``. This is
the only time the password is shown.

**Error 404:** User not found.

If nobody can log in as an administrator any more, run ``acmeeh admin reset-password`` on the
server instead.

**GET** ``/api/me``

Get the current authenticated user's profile. *admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "id": "550e8400-e29b-41d4-a716-446655440000",
     "username": "admin",
     "email": "admin@example.com",
     "role": "admin",
     "enabled": true,
     "created_at": "2025-01-15T10:30:00Z",
     "updated_at": "2025-01-15T10:30:00Z",
     "last_login_at": "2025-06-01T08:15:00Z"
   }

**POST** ``/api/me/reset-password``

Reset your own password. Returns the user object with a new server-generated password.
*admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "id": "550e8400-e29b-41d4-a716-446655440000",
     "username": "admin",
     "email": "admin@example.com",
     "role": "admin",
     "enabled": true,
     "created_at": "2025-01-15T10:30:00Z",
     "updated_at": "2025-06-15T12:45:00Z",
     "last_login_at": "2025-06-01T08:15:00Z",
     "password": "x9Y8w7V6u5T4s3R2"
   }

.. danger::
   **Important**

   The ``password`` field is only included in this response. Store it securely.


Audit Log
---------

The audit log records all administrative actions performed through the Admin API. Entries are
immutable and cannot be modified or deleted.

**GET** ``/api/audit-log``

Query the audit log with filtering and cursor-based pagination. *admin, auditor*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``action``
     - string
     - Filter by action type (e.g., ``user.create``, ``eab.revoke``)
   * - ``user_id``
     - UUID
     - Filter by the user who performed the action
   * - ``since``
     - ISO 8601
     - Return entries after this timestamp
   * - ``until``
     - ISO 8601
     - Return entries before this timestamp
   * - ``cursor``
     - string
     - Pagination cursor from the ``Link`` header
   * - ``limit``
     - integer
     - Maximum number of entries to return (default: 50)

**Response 200:**

.. code-block:: json

   [
     {
       "id": "aa0e8400-e29b-41d4-a716-446655440010",
       "user_id": "550e8400-e29b-41d4-a716-446655440000",
       "action": "user.create",
       "target_user_id": "770e8400-e29b-41d4-a716-446655440002",
       "details": {
         "username": "operator",
         "role": "auditor"
       },
       "ip_address": "10.0.1.50",
       "created_at": "2025-06-15T09:00:00Z"
     },
     {
       "id": "bb0e8400-e29b-41d4-a716-446655440011",
       "user_id": null,
       "action": "auth.login_failed",
       "target_user_id": null,
       "details": {
         "username": "unknown"
       },
       "ip_address": "192.168.1.100",
       "created_at": "2025-06-14T22:30:00Z"
     }
   ]

**Pagination:** The ``Link`` header contains the URL for the next page when
more results are available:

.. code-block:: text

   Link: <https://acme.example.com/api/audit-log?cursor=eyJ...&limit=50>; rel="next"

**POST** ``/api/audit-log/export``

Export audit log entries as an NDJSON (newline-delimited JSON) stream. Supports the same
filters as the list endpoint. *admin*

**Request body (optional):**

.. code-block:: json

   {
     "action": "user.create",
     "user_id": "550e8400-e29b-41d4-a716-446655440000",
     "since": "2025-01-01T00:00:00Z",
     "until": "2025-06-30T23:59:59Z"
   }

All filter fields are optional. Omit the request body or send ``{}`` to export all entries.

An export holds at most ``admin_api.max_page_size`` x 10 entries (10000 by default), newest first.
When more entries match, the oldest ones are left out and the response carries
``X-Export-Truncated: true`` and ``X-Export-Limit: <cap>``; narrow the filters (for example with
``since`` and ``until``) and export again to get the rest. The ``export_audit_log`` audit entry
records ``"truncated": true`` in that case.

**Response 200:** ``Content-Type: application/x-ndjson``

.. code-block:: text

   {"id":"aa0e...","user_id":"550e...","action":"user.create","target_user_id":"770e...","details":{"username":"operator","role":"auditor"},"ip_address":"10.0.1.50","created_at":"2025-06-15T09:00:00Z"}
   {"id":"bb0e...","user_id":null,"action":"auth.login_failed","target_user_id":null,"details":{"username":"unknown"},"ip_address":"192.168.1.100","created_at":"2025-06-14T22:30:00Z"}

**GET** ``/api/nonce-audit``

List the nonces that ACME clients have used, newest first. *admin, auditor*

The server only records them while ``nonce.audit_consumed`` is ``true``, and deletes them after
``nonce.audit_max_age_days`` (90 by default). Without records the list is empty.

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``nonce``
     - string
     - Filter by nonce (exact match)
   * - ``client_ip``
     - string
     - Filter by client address (exact match, written as in the response)
   * - ``since``
     - ISO 8601
     - Nonces used at or after this time (UTC when it has no offset)
   * - ``until``
     - ISO 8601
     - Nonces used at or before this time (UTC when it has no offset)
   * - ``limit``
     - integer
     - Maximum results to return (default: 50)
   * - ``offset``
     - integer
     - Offset for pagination

**Response 200:**

.. code-block:: json

   [
     {
       "nonce": "kP3vXo0mZ1c5Qe8hYw2rTg",
       "client_ip": "10.0.1.50",
       "consumed_at": "2026-12-31T09:00:00+00:00"
     }
   ]

``client_ip`` is ``null`` in the records made before ACMEEH 2.6.1. New records come in while you
read, so set ``until`` when you follow the pages of a busy server.


External Account Binding (EAB)
------------------------------

When ``acme.eab_required`` is ``true``, ACME clients must present a valid
EAB credential during account registration. Use these endpoints to create, list, limit, rotate and revoke EAB credentials.

**GET** ``/api/eab``

List the EAB credentials, newest first. *admin*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``kid``
     - string
     - The credential with exactly this key ID
   * - ``label``
     - string
     - Credentials whose label contains this text, in upper or lower case
   * - ``revoked``
     - boolean
     - ``true`` for the revoked credentials, ``false`` for the others
   * - ``limit``, ``offset``
     - integer
     - Page to return (see :ref:`admin-optional-pages`)

**Response 200:**

.. code-block:: json

   [
     {
       "id": "cc0e8400-e29b-41d4-a716-446655440020",
       "kid": "eab-key-001",
       "label": "Team Alpha",
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
       "used": true,
       "used_at": "2025-06-16T11:00:00Z",
       "revoked": false,
       "created_at": "2025-06-15T10:00:00Z"
     },
     {
       "id": "cc0e8400-e29b-41d4-a716-446655440021",
       "kid": "eab-key-002",
       "label": "Team Beta",
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "account_id": null,
       "used": false,
       "used_at": null,
       "revoked": false,
       "created_at": "2025-06-15T10:05:00Z"
     }
   ]

Every credential returned by this API also carries:

.. list-table::
   :header-rows: 1

   * - Field
     - Description
   * - ``max_accounts``
     - Limit set on the credential: a number, ``"unlimited"``, or ``null`` to follow
       ``acme.eab_reusable``
   * - ``effective_max_accounts``
     - Limit in force; ``null`` means unlimited
   * - ``accounts_registered``
     - Accounts ever created with the credential; never decreases
   * - ``remaining_accounts``
     - Accounts that can still be created; ``null`` means unlimited, ``0`` once revoked
   * - ``active_accounts``
     - Accounts whose status is ``valid``
   * - ``hmac_rotated_at``
     - Last rotation of the HMAC key, or ``null``

**POST** ``/api/eab``

Create a new EAB credential. The ``hmac_key`` is only returned in this response.
``max_accounts`` and ``description`` are optional.
*admin*

**Request body:**

.. code-block:: json

   {
     "kid": "eab-key-003",
     "label": "Team Gamma",
     "max_accounts": 3,
     "description": "INC-1234"
   }

**Response 201:**

.. code-block:: json

   {
     "id": "cc0e8400-e29b-41d4-a716-446655440022",
     "kid": "eab-key-003",
     "label": "Team Gamma",
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "account_id": null,
     "used": false,
     "used_at": null,
     "revoked": false,
     "created_at": "2025-06-15T10:10:00Z",
     "hmac_key": "dGhpc0lzQVNlY3JldEtleUZvckVBQg"
   }

.. danger::
   **Important**

   The ``hmac_key`` is base64url-encoded and is only shown at creation time
   (and after a rotation, for the new key).
   Provide the ``kid`` and ``hmac_key`` to the ACME client for use
   during account registration with External Account Binding.

**Error 400:** Missing ``kid`` field, or a ``kid`` or ``label`` with control or invisible characters
(line breaks, tabs, terminal escapes, zero-width characters). Credentials created before this check
keep working, so a client should still filter what it displays.

**GET** ``/api/eab/{cred_id}``

Get a specific EAB credential. The ``hmac_key`` is never included in this response.
*admin*

**Response 200:**

.. code-block:: json

   {
     "id": "cc0e8400-e29b-41d4-a716-446655440020",
     "kid": "eab-key-001",
     "label": "Team Alpha",
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
     "used": true,
     "used_at": "2025-06-16T11:00:00Z",
     "revoked": false,
     "created_at": "2025-06-15T10:00:00Z"
   }

**Error 404:** EAB credential not found.

**POST** ``/api/eab/{cred_id}/revoke``

Revoke an EAB credential so it can no longer be used for account registration.
Every ACME account that was registered with this credential is cascaded to
``revoked`` status (RFC 8555 §7.1.2) and its pending/valid authorizations
are deactivated — the client cannot place further orders. Under
``acme.eab_reusable`` a single EAB may have registered many accounts over
time; all of them are revoked, not only the currently-bound one. The
cascade is a no-op for accounts already ``deactivated`` or ``revoked``, and
the outcome is recorded in the audit log entry under
``details.linked_accounts`` (every valid account registered with this EAB)
and ``details.revoked_accounts`` (the subset whose status transitioned on
this call). *admin*

**Response 200:**

.. code-block:: json

   {
     "id": "cc0e8400-e29b-41d4-a716-446655440021",
     "kid": "eab-key-002",
     "label": "Team Beta",
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "account_id": null,
     "used": false,
     "used_at": null,
     "revoked": true,
     "created_at": "2025-06-15T10:05:00Z"
   }

**Error 404:** EAB credential not found.

**PATCH** ``/api/eab/{cred_id}``

Change the label of the credential, or how many ACME accounts may be created with it. Send
``label``, ``max_accounts`` or both; what you leave out does not change. *admin*

.. code-block:: json

   {"label": "Web cluster", "max_accounts": 3, "description": "INC-1234: three-node cluster"}

``label`` is a text of 255 characters at most, for people only, without control or
invisible characters. An empty string removes it. The audit log records label changes as
``update_eab_label`` and limit changes as ``update_eab_policy``.

``max_accounts`` is a positive integer, ``"unlimited"``, or ``null`` to follow
``acme.eab_reusable``. Every account ever created counts, including revoked and
deactivated ones. Lowering the limit blocks new accounts and never revokes existing
ones. To open *n* places, set ``accounts_registered`` + *n*: a credential with 5
accounts takes no new one until its limit is 6.

Opening places gives value again to every copy of the HMAC key in circulation. When a
machine is replaced, revoke its account, rotate the key, then raise the limit.

**Error 409:** the credential is revoked.

**POST** ``/api/eab/{cred_id}/rotate-hmac``

Replace the HMAC key. The new ``hmac_key`` is only returned in this response. The kid,
the identifiers and the existing accounts do not change. *admin*

**Error 409:** the credential is revoked.

.. warning::

   Rotating the key is not enough after a leak. An account created by an intruder stays
   active and receives the identifiers added later.

   1. Rotate the key.
   2. List the accounts of the credential (``GET /api/accounts?eab_kid=...``) and have
      their owner confirm each one. Accounts that predate ``010_account_eab_link`` may
      have no kid: check those too.
   3. Revoke the unknown accounts (``POST /api/accounts/{id}/revoke``).
   4. Revoke their certificates (``POST /api/certificates/bulk-revoke`` with
      ``account_id``, first with ``dry_run``): they stay valid otherwise. If you cannot tell which
      accounts are legitimate, filter on ``eab_kid`` instead: that covers the certificates of every
      account created with the credential.

Operation descriptions
^^^^^^^^^^^^^^^^^^^^^^

Operations that change an EAB credential, an allowed identifier, an account, an order or an
authorization, and the revocation of a single certificate, accept a
``description`` in their JSON body (1024 characters at most), ``DELETE`` included. It is
stored in the ``details`` of the audit entry and passed to the ``audit.entry`` hook. Never
put a secret in it. A reverse proxy in front of the admin API must forward the body of
``DELETE`` requests; with ``admin_api.require_description`` a lost body is answered by 400.

What to tell ACME client owners
^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^

- The HMAC key only serves to create an ACME account, never to order or renew.
- Rotating it does not interrupt a client that is already registered.
- Quote the kid, which is not secret, in every request. Never send the HMAC key.

.. important::

   Migration ``013_eab_lifecycle`` does not support a rolling upgrade: a node of an older
   version creates accounts without counting them. Stop every node, run
   ``acmeeh db migrate`` with ``database.auto_setup: true``, then start the new version.
   ACMEEH refuses to start while the columns are missing.


EAB Allowed Identifiers
^^^^^^^^^^^^^^^^^^^^^^^^

Associate allowed identifiers with EAB credentials to restrict which identifiers
an account registered with a given EAB credential may request certificates for.

Changes take effect immediately. Adding or removing an association is applied to
**every** ACME account registered with the credential (all of them when
``acme.eab_reusable`` is ``true``), so clients do not have to call ``newAccount``
again. A removal is applied to an account only if no *other* EAB credential held
by that account still grants the identifier. If propagating a removal fails, the
request returns an error instead of ``204`` so that the revocation is not silently
lost; the call is idempotent and can be retried.

.. note::

   An allowed identifier assigned directly to an account
   (``/api/allowed-identifiers/{id}/accounts/{account_id}``) is stored in the same
   row as an EAB-derived one. Removing the identifier from the EAB therefore also
   revokes the direct assignment on the accounts holding that EAB.

   Accounts registered through a reusable EAB *before* the ``010_account_eab_link``
   migration have no recorded registration link, except for the most recent one.
   For those older accounts, re-registration (``newAccount``) or a direct
   ``/api/allowed-identifiers/{id}/accounts/{account_id}`` call is still needed.

**GET** ``/api/eab/{cred_id}/allowed-identifiers``

List allowed identifiers associated with an EAB credential. *admin*

Takes ``limit`` and ``offset`` (see :ref:`admin-optional-pages`).

**Response 200:**

.. code-block:: json

   [
     {
       "id": "ee0e8400-e29b-41d4-a716-446655440040",
       "identifier_type": "dns",
       "identifier_value": "*.example.com",
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "created_at": "2025-06-15T10:00:00Z"
     }
   ]

**Error 404:** EAB credential not found.

**PUT** ``/api/eab/{cred_id}/allowed-identifiers/{identifier_id}``

Associate an allowed identifier with an EAB credential. *admin*

**Response:** ``204 No Content``

**Error 404:** EAB credential or identifier not found.

**DELETE** ``/api/eab/{cred_id}/allowed-identifiers/{identifier_id}``

Remove the association between an allowed identifier and an EAB credential. *admin*

**Response:** ``204 No Content``

**Error 404:** EAB credential or identifier not found.


EAB CSR Profile
^^^^^^^^^^^^^^^^

Assign a CSR profile to an EAB credential. Accounts registered with this credential
will have their certificate requests validated against the assigned profile.
Assigning or removing a profile is applied immediately to every account registered
with the credential, with the same rules as for allowed identifiers (a removal does
not apply to an account while another of its EAB credentials still assigns the same
profile, and a failed removal is reported as an error).

**GET** ``/api/eab/{cred_id}/csr-profile``

Get the CSR profile assigned to an EAB credential. Returns ``null`` if no
profile is assigned. *admin*

**Response 200 (profile assigned):**

.. code-block:: json

   {
     "id": "ff0e8400-e29b-41d4-a716-446655440050",
     "name": "server-tls",
     "description": "Standard server TLS profile",
     "profile_data": {
       "key_usages": ["digital_signature", "key_encipherment"],
       "extended_key_usages": ["server_auth"],
       "validity_days": 90
     },
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "created_at": "2025-06-15T10:00:00Z",
     "updated_at": "2025-06-15T10:00:00Z"
   }

**Response 200 (no profile assigned):**

.. code-block:: json

   null

**Error 404:** EAB credential not found.

**PUT** ``/api/eab/{cred_id}/csr-profile/{profile_id}``

Assign a CSR profile to an EAB credential. *admin*

**Response:** ``204 No Content``

**Error 404:** EAB credential or CSR profile not found.

**DELETE** ``/api/eab/{cred_id}/csr-profile/{profile_id}``

Remove the CSR profile assignment from an EAB credential. *admin*

**Response:** ``204 No Content``

**Error 404:** EAB credential or CSR profile not found.


Allowed Identifiers
-------------------

Per-account identifier allowlists. When ``security.identifier_policy.enforce_account_allowlist``
is enabled, accounts can only request certificates for identifiers explicitly assigned to them.
Identifiers support wildcards (e.g., ``*.example.com``).

DNS values are normalised before they are stored: lower-cased, one trailing dot removed and
internationalised labels converted to their A-label form. Labels may only contain letters, digits
and hyphens (1-63 characters), the whole name is at most 253 characters and IP literals must be
added with type ``ip``.

IP values are stored in canonical form (RFC 5952 for IPv6: ``2001:0DB8::1`` becomes
``2001:db8::1``) and compared in that form, whatever spelling the ACME client sends. Addresses
with a zone (``fe80::1%eth0``) are refused, both here and in orders.

.. note::

   A wildcard entry ``*.example.com`` authorises ``example.com`` itself and every deeper level
   (``a.b.example.com``), not only a single label below the base.

.. note::

   A plain entry such as ``example.com`` authorises that exact name only. It does **not**
   authorise the wildcard identifier ``*.example.com``: a wildcard certificate requires a
   wildcard entry.

**GET** ``/api/allowed-identifiers``

List the allowed identifier entries, newest first. *admin*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``type``
     - string
     - ``dns`` or ``ip``
   * - ``value``
     - string
     - The entry for this name or address, in any spelling (``BÜCHER.example``,
       ``2001:0DB8::1``). The match is exact: ``www.example.com`` does not find the wildcard entry
       that covers it.
   * - ``limit``, ``offset``
     - integer
     - Page to return (see :ref:`admin-optional-pages`)

**Response 200:**

.. code-block:: json

   [
     {
       "id": "ee0e8400-e29b-41d4-a716-446655440040",
       "identifier_type": "dns",
       "identifier_value": "*.example.com",
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "created_at": "2025-06-15T10:00:00Z",
       "account_ids": [
         "dd0e8400-e29b-41d4-a716-446655440030",
         "dd0e8400-e29b-41d4-a716-446655440031"
       ]
     },
     {
       "id": "ee0e8400-e29b-41d4-a716-446655440041",
       "identifier_type": "dns",
       "identifier_value": "internal.corp.local",
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "created_at": "2025-06-15T10:05:00Z",
       "account_ids": []
     }
   ]

**POST** ``/api/allowed-identifiers``

Create an allowed identifier entry. *admin*

**Request body:**

.. code-block:: json

   {
     "type": "dns",
     "value": "*.example.com"
   }

**Response 201:**

.. code-block:: json

   {
     "id": "ee0e8400-e29b-41d4-a716-446655440042",
     "identifier_type": "dns",
     "identifier_value": "*.example.com",
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "created_at": "2025-06-15T10:15:00Z",
     "account_ids": []
   }

**Error 400:** Missing ``type`` or ``value`` field.

**GET** ``/api/allowed-identifiers/{id}``

Get a specific allowed identifier entry, including associated account IDs.
*admin*

**Response 200:**

.. code-block:: json

   {
     "id": "ee0e8400-e29b-41d4-a716-446655440040",
     "identifier_type": "dns",
     "identifier_value": "*.example.com",
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "created_at": "2025-06-15T10:00:00Z",
     "account_ids": [
       "dd0e8400-e29b-41d4-a716-446655440030",
       "dd0e8400-e29b-41d4-a716-446655440031"
     ]
   }

**Error 404:** Identifier not found.

**DELETE** ``/api/allowed-identifiers/{id}``

Delete an allowed identifier entry. This cascades to remove all account associations
for this identifier. *admin*

**Response:** ``204 No Content``

**Error 404:** Identifier not found.

**PUT** ``/api/allowed-identifiers/{identifier_id}/accounts/{account_id}``

Associate an allowed identifier with an ACME account. After this association, the account
is permitted to request certificates for this identifier. *admin*

**Response:** ``204 No Content``

**Error 404:** Identifier or account not found.

**DELETE** ``/api/allowed-identifiers/{identifier_id}/accounts/{account_id}``

Remove the association between an allowed identifier and an ACME account. The account
will no longer be permitted to request certificates for this identifier.
*admin*

**Response:** ``204 No Content``

**Error 404:** Identifier or account not found.

**GET** ``/api/accounts/{account_id}/allowed-identifiers``

List the allowed identifiers of a specific ACME account. *admin*

Takes ``limit`` and ``offset`` (see :ref:`admin-optional-pages`).

**Response 200:**

.. code-block:: json

   [
     {
       "id": "ee0e8400-e29b-41d4-a716-446655440040",
       "identifier_type": "dns",
       "identifier_value": "*.example.com",
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "created_at": "2025-06-15T10:00:00Z",
       "account_ids": [
         "dd0e8400-e29b-41d4-a716-446655440030"
       ]
     }
   ]

**Error 404:** Account not found.


CSR Profiles
------------

Manage certificate profiles that control key usages, extended key usages, validity period, and
other certificate properties. Profiles can be assigned to ACME accounts to enforce certificate
policies per account. Set ``security.require_csr_profile: true`` to reject certificate
finalization for accounts without an assigned profile (see :ref:`csr-profile-enforcement`).

**GET** ``/api/csr-profiles``

List the CSR profiles, newest first. *admin, auditor*

Takes ``limit`` and ``offset`` (see :ref:`admin-optional-pages`).

**Response 200:**

.. code-block:: json

   [
     {
       "id": "ff0e8400-e29b-41d4-a716-446655440050",
       "name": "server-tls",
       "description": "Standard server TLS profile",
       "profile_data": {
         "key_usages": ["digital_signature", "key_encipherment"],
         "extended_key_usages": ["server_auth"],
         "validity_days": 90
       },
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "created_at": "2025-06-15T10:00:00Z",
       "updated_at": "2025-06-15T10:00:00Z"
     },
     {
       "id": "ff0e8400-e29b-41d4-a716-446655440051",
       "name": "client-auth",
       "description": "Client authentication profile",
       "profile_data": {
         "key_usages": ["digital_signature"],
         "extended_key_usages": ["client_auth"],
         "validity_days": 365
       },
       "created_by": "550e8400-e29b-41d4-a716-446655440000",
       "created_at": "2025-06-15T10:05:00Z",
       "updated_at": "2025-06-15T10:05:00Z"
     }
   ]

**POST** ``/api/csr-profiles``

Create a new CSR profile. *admin*

**Request body:**

.. code-block:: json

   {
     "name": "server-tls",
     "description": "Standard server TLS profile",
     "profile_data": {
       "key_usages": ["digital_signature", "key_encipherment"],
       "extended_key_usages": ["server_auth"],
       "validity_days": 90
     }
   }

**Response 201:**

.. code-block:: json

   {
     "id": "ff0e8400-e29b-41d4-a716-446655440052",
     "name": "server-tls",
     "description": "Standard server TLS profile",
     "profile_data": {
       "key_usages": ["digital_signature", "key_encipherment"],
       "extended_key_usages": ["server_auth"],
       "validity_days": 90
     },
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "created_at": "2025-06-15T10:20:00Z",
     "updated_at": "2025-06-15T10:20:00Z"
   }

**Error 400:** Missing ``name`` or ``profile_data`` field, or a ``name`` or ``description`` with
control or invisible characters. The description may have line breaks and tabs.

**GET** ``/api/csr-profiles/{profile_id}``

Get a specific CSR profile, including the list of associated account IDs.
*admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "id": "ff0e8400-e29b-41d4-a716-446655440050",
     "name": "server-tls",
     "description": "Standard server TLS profile",
     "profile_data": {
       "key_usages": ["digital_signature", "key_encipherment"],
       "extended_key_usages": ["server_auth"],
       "validity_days": 90
     },
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "created_at": "2025-06-15T10:00:00Z",
     "updated_at": "2025-06-15T10:00:00Z",
     "account_ids": [
       "dd0e8400-e29b-41d4-a716-446655440030"
     ]
   }

**Error 404:** CSR profile not found.

**PUT** ``/api/csr-profiles/{profile_id}``

Update a CSR profile. This is a full replacement --- all fields must be provided.
*admin*

**Request body:**

.. code-block:: json

   {
     "name": "server-tls-updated",
     "description": "Updated server TLS profile with longer validity",
     "profile_data": {
       "key_usages": ["digital_signature", "key_encipherment"],
       "extended_key_usages": ["server_auth"],
       "validity_days": 180
     }
   }

**Response 200:**

.. code-block:: json

   {
     "id": "ff0e8400-e29b-41d4-a716-446655440050",
     "name": "server-tls-updated",
     "description": "Updated server TLS profile with longer validity",
     "profile_data": {
       "key_usages": ["digital_signature", "key_encipherment"],
       "extended_key_usages": ["server_auth"],
       "validity_days": 180
     },
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "created_at": "2025-06-15T10:00:00Z",
     "updated_at": "2025-06-15T14:00:00Z"
   }

**Error 400:** Missing ``name`` or ``profile_data`` field, or a ``name`` or ``description`` with
control or invisible characters. The description may have line breaks and tabs.

**Error 404:** CSR profile not found.

**DELETE** ``/api/csr-profiles/{profile_id}``

Delete a CSR profile. *admin*

**Response:** ``204 No Content``

**Error 404:** CSR profile not found.

**POST** ``/api/csr-profiles/{profile_id}/validate``

Dry-run validate a CSR against a profile without issuing a certificate. Useful for testing
that a CSR conforms to a profile's constraints before submitting an order.
*admin, auditor*

**Request body:**

.. code-block:: json

   {
     "csr": "MIICYzCCAUsCAQAwHj...base64-DER-encoded-CSR"
   }

**Response 200:** Validation result object describing whether the CSR passes
the profile's requirements, and any violations found.

**Error 404:** CSR profile not found.

**PUT** ``/api/csr-profiles/{profile_id}/accounts/{account_id}``

Assign a CSR profile to an ACME account. The account's certificate requests will be
validated against this profile. *admin*

**Response:** ``204 No Content``

**Error 404:** CSR profile or account not found.

**DELETE** ``/api/csr-profiles/{profile_id}/accounts/{account_id}``

Remove a CSR profile assignment from an ACME account. The account will revert to the
default certificate policy. *admin*

**Response:** ``204 No Content``

**Error 404:** CSR profile or account not found.

**GET** ``/api/accounts/{account_id}/csr-profile``

Get the CSR profile assigned to a specific ACME account. Returns ``null`` if no
profile is assigned. *admin, auditor*

**Response 200 (profile assigned):**

.. code-block:: json

   {
     "id": "ff0e8400-e29b-41d4-a716-446655440050",
     "name": "server-tls",
     "description": "Standard server TLS profile",
     "profile_data": {
       "key_usages": ["digital_signature", "key_encipherment"],
       "extended_key_usages": ["server_auth"],
       "validity_days": 90
     },
     "created_by": "550e8400-e29b-41d4-a716-446655440000",
     "created_at": "2025-06-15T10:00:00Z",
     "updated_at": "2025-06-15T10:00:00Z"
   }

**Response 200 (no profile assigned):**

.. code-block:: json

   null

**Error 404:** Account not found.


CSR Profile Reference
---------------------

The ``profile_data`` object controls how CSRs are validated against the profile. All fields
are optional --- omitted fields disable that particular check. Here is a complete example with every
supported field:

.. code-block:: json

   {
     "authorized_keys": {
       "RSA": 2048,
       "EC.secp256r1": 256,
       "EC.secp384r1": 384,
       "EC.secp521r1": 521,
       "Ed25519": 0,
       "Ed448": 0
     },
     "authorized_signature_algorithms": [
       "SHA256withRSA",
       "SHA384withRSA",
       "SHA512withRSA",
       "SHA256withECDSA",
       "SHA384withECDSA",
       "SHA512withECDSA",
       "Ed25519",
       "Ed448"
     ],
     "authorized_key_usages": [
       "digital_signature",
       "content_commitment",
       "key_encipherment",
       "data_encipherment",
       "key_agreement",
       "key_cert_sign",
       "crl_sign",
       "encipher_only",
       "decipher_only"
     ],
     "authorized_extended_key_usages": [
       "serverAuth",
       "clientAuth",
       "codeSigning",
       "emailProtection",
       "timeStamping",
       "OCSPSigning"
     ],
     "common_name_minimum": 0,
     "common_name_maximum": -1,
     "common_name_regex": ".*",
     "san_minimum": -1,
     "san_maximum": -1,
     "san_regex": ".*",
     "san_types": [
       "DNS_NAME",
       "IP_ADDRESS",
       "RFC822_NAME",
       "URI"
     ],
     "subject_regex": ".*",
     "wildcard_in_common_name": true,
     "wildcard_in_san": true,
     "max_subdomain_depth": 10,
     "depth_base_domains": ["corp.internal"],
     "reuse_key": true,
     "renewal_window_days": 0
   }

Field Reference
^^^^^^^^^^^^^^^

.. list-table::
   :header-rows: 1

   * - Field
     - Type
     - Description
   * - ``authorized_keys``
     - object
     - Map of key type label to minimum key size in bits. Use ``0`` for fixed-size
       algorithms (Ed25519, Ed448). CSRs with a key type not in this map are rejected.
   * - ``authorized_signature_algorithms``
     - array of strings
     - Allowed CSR signature algorithms. Values are case-sensitive and must match exactly.
   * - ``authorized_key_usages``
     - array of strings
     - Allowed Key Usage extension values. If the CSR includes a Key Usage extension with
       values not in this list, validation fails.
   * - ``authorized_extended_key_usages``
     - array of strings
     - Allowed Extended Key Usage values. If the CSR includes an EKU extension with
       values not in this list, validation fails.
   * - ``common_name_minimum``
     - integer
     - Minimum number of CN attributes required. ``-1`` = no minimum (default).
   * - ``common_name_maximum``
     - integer
     - Maximum number of CN attributes allowed. ``-1`` = no maximum (default).
   * - ``common_name_regex``
     - string
     - Python regex that each CN value must fully match (``fullmatch``).
   * - ``san_minimum``
     - integer
     - Minimum number of SANs required. ``-1`` = no minimum (default).
   * - ``san_maximum``
     - integer
     - Maximum number of SANs allowed. ``-1`` = no maximum (default).
   * - ``san_regex``
     - string
     - Python regex that each SAN value must fully match.
   * - ``san_types``
     - array of strings
     - Allowed SAN types. CSRs containing a SAN type not in this list are rejected.
   * - ``subject_regex``
     - string
     - Python regex matched against the CSR subject in RFC 4514 format
       (e.g., ``CN=example.com,O=Corp,C=US``).
   * - ``wildcard_in_common_name``
     - boolean
     - ``false`` rejects CN values starting with ``*.``.
       Omit or set ``true`` to allow wildcards.
   * - ``wildcard_in_san``
     - boolean
     - ``false`` rejects DNS SAN values starting with ``*.``.
       Omit or set ``true`` to allow wildcards.
   * - ``max_subdomain_depth``
     - integer
     - Maximum number of labels beyond a base domain. Requires ``depth_base_domains``.
       Example: depth 2 with base ``corp.internal`` allows ``a.b.corp.internal``
       but not ``a.b.c.corp.internal``.
   * - ``depth_base_domains``
     - array of strings
     - Base domains for subdomain depth checking. Both this and ``max_subdomain_depth``
       must be present for the check to activate.
   * - ``reuse_key``
     - boolean
     - ``false`` rejects CSRs whose public key matches a previously-issued certificate.
       Omit or set ``true`` to allow key reuse.
   * - ``renewal_window_days``
     - integer
     - When positive, blocks issuance if an active certificate for the same hosts does not
       expire within this many days. ``0`` disables the check (default).

Allowed Values
^^^^^^^^^^^^^^

Key Type Labels (``authorized_keys``)
""""""""""""""""""""""""""""""""""""""

Key type labels must match exactly what the server derives from the CSR public key:

.. list-table::
   :header-rows: 1

   * - Label
     - Key Type
     - Size Constraint
   * - ``RSA``
     - RSA
     - Minimum bits (e.g., 2048)
   * - ``EC.secp256r1``
     - ECDSA P-256
     - 256
   * - ``EC.secp384r1``
     - ECDSA P-384
     - 384
   * - ``EC.secp521r1``
     - ECDSA P-521
     - 521
   * - ``Ed25519``
     - EdDSA (Curve25519)
     - Fixed --- use 0
   * - ``Ed448``
     - EdDSA (Curve448)
     - Fixed --- use 0
   * - ``ML-DSA-44``
     - ML-DSA, NIST category 2 (post-quantum)
     - Fixed --- use 0
   * - ``ML-DSA-65``
     - ML-DSA, NIST category 3 (post-quantum)
     - Fixed --- use 0
   * - ``ML-DSA-87``
     - ML-DSA, NIST category 5 (post-quantum)
     - Fixed --- use 0

The ``EC.`` prefix followed by the curve name is required for elliptic curve keys. The curve name
comes from Python's ``cryptography`` library (e.g., ``secp256r1``, not ``prime256v1``).

Signature Algorithms (``authorized_signature_algorithms``)
""""""""""""""""""""""""""""""""""""""""""""""""""""""""""

These are the only recognized values (case-sensitive):

.. list-table::
   :header-rows: 1

   * - Value
     - Algorithm
   * - ``SHA256withRSA``
     - RSA with SHA-256
   * - ``SHA384withRSA``
     - RSA with SHA-384
   * - ``SHA512withRSA``
     - RSA with SHA-512
   * - ``SHA256withECDSA``
     - ECDSA with SHA-256
   * - ``SHA384withECDSA``
     - ECDSA with SHA-384
   * - ``SHA512withECDSA``
     - ECDSA with SHA-512
   * - ``Ed25519``
     - EdDSA Curve25519
   * - ``Ed448``
     - EdDSA Curve448
   * - ``ML-DSA-44``
     - ML-DSA-44 (FIPS 204)
   * - ``ML-DSA-65``
     - ML-DSA-65 (FIPS 204)
   * - ``ML-DSA-87``
     - ML-DSA-87 (FIPS 204)

A profile can only let through what the global policy allows: ML-DSA CSRs must also be listed
in ``security.allowed_csr_signature_algorithms``, and they must meet
``security.min_csr_mldsa_parameter_set`` (see the configuration reference).

.. danger::
   **Important**

   Algorithm names are **case-sensitive** and use a specific format
   (e.g., ``SHA256withRSA``, not ``sha256WithRSAEncryption``).
   Algorithms not listed above (DSA, MD5, SHA-1, GOST, RSASSA-PSS) are not supported.

Key Usages (``authorized_key_usages``)
"""""""""""""""""""""""""""""""""""""""

Values use ``snake_case`` matching Python's ``cryptography.x509.KeyUsage`` attributes:

.. list-table::
   :header-rows: 1

   * - Value
     - Description
   * - ``digital_signature``
     - Verify digital signatures (TLS, authentication)
   * - ``content_commitment``
     - Non-repudiation
   * - ``key_encipherment``
     - Encrypt keys (RSA key exchange)
   * - ``data_encipherment``
     - Encrypt data directly
   * - ``key_agreement``
     - Key agreement (ECDH)
   * - ``key_cert_sign``
     - Sign certificates (CA only)
   * - ``crl_sign``
     - Sign CRLs (CA only)
   * - ``encipher_only``
     - Encipher during key agreement
   * - ``decipher_only``
     - Decipher during key agreement

Extended Key Usages (``authorized_extended_key_usages``)
""""""""""""""""""""""""""""""""""""""""""""""""""""""""

Values use ``camelCase`` names. Only these six OIDs are mapped by name:

.. list-table::
   :header-rows: 1

   * - Value
     - OID
     - Description
   * - ``serverAuth``
     - 1.3.6.1.5.5.7.3.1
     - TLS server authentication
   * - ``clientAuth``
     - 1.3.6.1.5.5.7.3.2
     - TLS client authentication
   * - ``codeSigning``
     - 1.3.6.1.5.5.7.3.3
     - Code signing
   * - ``emailProtection``
     - 1.3.6.1.5.5.7.3.4
     - S/MIME email
   * - ``timeStamping``
     - 1.3.6.1.5.5.7.3.8
     - Trusted timestamping
   * - ``OCSPSigning``
     - 1.3.6.1.5.5.7.3.9
     - OCSP response signing

For EKU OIDs not listed above, the dotted-string OID itself (e.g., ``1.3.6.1.5.5.7.3.17``) is
used as the comparison value.

SAN Types (``san_types``)
"""""""""""""""""""""""""

.. list-table::
   :header-rows: 1

   * - Value
     - Description
   * - ``DNS_NAME``
     - DNS domain name
   * - ``IP_ADDRESS``
     - IPv4 or IPv6 address
   * - ``RFC822_NAME``
     - Email address
   * - ``URI``
     - Uniform Resource Identifier

Example Profiles
^^^^^^^^^^^^^^^^

Web Server TLS
""""""""""""""

.. code-block:: json

   {
     "authorized_keys": { "RSA": 2048, "EC.secp256r1": 256, "EC.secp384r1": 384 },
     "authorized_signature_algorithms": ["SHA256withRSA", "SHA384withRSA", "SHA256withECDSA", "SHA384withECDSA"],
     "authorized_key_usages": ["digital_signature", "key_encipherment"],
     "authorized_extended_key_usages": ["serverAuth"],
     "common_name_minimum": 1,
     "common_name_maximum": 1,
     "common_name_regex": "^[a-z0-9.-]+\\.corp\\.internal$",
     "san_minimum": 1,
     "san_maximum": 10,
     "san_regex": "^[a-z0-9.-]+\\.corp\\.internal$",
     "san_types": ["DNS_NAME"],
     "wildcard_in_common_name": false,
     "wildcard_in_san": false,
     "max_subdomain_depth": 2,
     "depth_base_domains": ["corp.internal"],
     "reuse_key": false,
     "renewal_window_days": 30
   }

Client Authentication
"""""""""""""""""""""

.. code-block:: json

   {
     "authorized_keys": { "RSA": 2048, "EC.secp256r1": 256 },
     "authorized_signature_algorithms": ["SHA256withRSA", "SHA256withECDSA"],
     "authorized_key_usages": ["digital_signature"],
     "authorized_extended_key_usages": ["clientAuth"],
     "san_minimum": 1,
     "san_maximum": 1,
     "san_types": ["RFC822_NAME"],
     "wildcard_in_common_name": false,
     "reuse_key": false
   }

Code Signing
""""""""""""

.. code-block:: json

   {
     "authorized_keys": { "RSA": 4096, "EC.secp384r1": 384 },
     "authorized_signature_algorithms": ["SHA384withRSA", "SHA512withRSA", "SHA384withECDSA"],
     "authorized_key_usages": ["digital_signature"],
     "authorized_extended_key_usages": ["codeSigning"],
     "common_name_minimum": 1,
     "common_name_maximum": 1,
     "reuse_key": false
   }


ACME Accounts
-------------

Inspect the ACME accounts of the server, correct their contacts and revoke them. ACME clients create
and deactivate accounts through the RFC 8555 ``/new-account`` and account update flows
(:doc:`api-reference`). An ``auditor`` can read accounts but not change them, and sees the JWK
thumbprint instead of the full JWK.

**GET** ``/api/accounts``

List ACME accounts with filtering and offset-based pagination.
*admin, auditor*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``status``
     - string
     - Filter by account status. One of ``valid``, ``deactivated``, ``revoked``.
   * - ``eab_only``
     - boolean
     - When ``true``, return only accounts registered via External Account Binding.
       Accepts ``true``/``false``/``1``/``0``.
   * - ``eab_kid``
     - string
     - Return only the accounts registered with this EAB ``kid``. Implies ``eab_only=true``.
   * - ``contact``
     - string
     - Case-insensitive substring match against registered contact URIs
       (e.g. ``example.com`` matches ``mailto:ops@example.com``).
   * - ``created_before``
     - ISO 8601
     - Only accounts created strictly before this timestamp.
   * - ``created_after``
     - ISO 8601
     - Only accounts created strictly after this timestamp.
   * - ``limit``
     - integer
     - Maximum results to return (default: ``admin_api.default_page_size``, typically 50).
   * - ``offset``
     - integer
     - Offset for pagination (default: 0).

**Response 200 (admin role):**

.. code-block:: json

   [
     {
       "id": "dd0e8400-e29b-41d4-a716-446655440030",
       "jwk_thumbprint": "x8F2...sha256-b64url",
       "jwk": {
         "kty": "EC",
         "crv": "P-256",
         "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
         "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
       },
       "status": "valid",
       "tos_agreed": true,
       "eab_kid": "kid-team-a",
       "created_at": "2026-01-05T09:12:00+00:00",
       "updated_at": "2026-01-05T09:12:00+00:00"
     }
   ]

**Response 200 (auditor role):** same shape as above, but the ``jwk`` field is omitted;
only ``jwk_thumbprint`` is exposed.

**Pagination:** Offset-based with a ``Link`` header when more results are available:

.. code-block:: text

   Link: <https://acme.example.com/api/accounts?limit=50&offset=50>; rel="next"

**Errors:**

* **400** — invalid ``status``, ``eab_only``, ``created_before``, ``created_after``,
  ``limit``, or ``offset``.
* **401** — missing or invalid bearer token.
* **403** — caller lacks the ``admin`` or ``auditor`` role.

**GET** ``/api/accounts/{account_id}``

Get a single ACME account with its registered contacts, bound EAB ``kid`` (if any),
and assigned CSR profile (if any). *admin, auditor*

**Response 200 (admin role):**

.. code-block:: json

   {
     "id": "dd0e8400-e29b-41d4-a716-446655440030",
     "jwk_thumbprint": "x8F2...sha256-b64url",
     "jwk": {
       "kty": "EC",
       "crv": "P-256",
       "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
       "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
     },
     "status": "valid",
     "tos_agreed": true,
     "eab_kid": "kid-team-a",
     "created_at": "2026-01-05T09:12:00+00:00",
     "updated_at": "2026-01-05T09:12:00+00:00",
     "contacts": ["mailto:ops@example.com"],
     "csr_profile_id": "aa0e8400-e29b-41d4-a716-446655440090"
   }

The ``contacts`` array is always present (empty when no contacts are registered).
``csr_profile_id`` is only present when a CSR profile has been assigned to the account
(see :ref:`csr-profile-enforcement`). ``eab_kid`` is ``null`` when the account was not
registered via External Account Binding.

**Response 200 (auditor role):** same shape, but the ``jwk`` field is omitted.

**Errors:**

* **401** — missing or invalid bearer token.
* **403** — caller lacks the ``admin`` or ``auditor`` role.
* **404** — no ACME account with that ID.

**PUT** ``/api/accounts/{account_id}/contacts``

Replace the contacts of an account, for example when the expiration warnings go to someone who has
left. The list replaces all the former contacts. *admin*

.. code-block:: json

   {
     "contacts": ["mailto:web-team@example.com"],
     "description": "INC-1234: new owner"
   }

The rules are those of ACME clients: ``mailto:`` addresses only, without duplicates, in one of the
``email.allowed_domains`` if that is set. An empty list removes every contact, unless
``email.require_contact`` is ``true``. ``account.allow_contact_update`` does not apply here, it only
restricts the clients. A client that sends its own contacts later overwrites yours.

The audit log keeps the former and the new addresses under ``replace_account_contacts``.

**Response 200:** the account, as returned by ``GET /api/accounts/{account_id}``.

**Error 400:** ``contacts`` is missing, or one of the addresses is refused.

**Error 404:** account not found. **Error 409:** the account is revoked or deactivated.

**GET** ``/api/accounts/{account_id}/check-identifier``

Find out whether an account may order a certificate for a name, and if not, why. Nothing is
created and nobody is notified. *admin, auditor*

.. list-table::
   :header-rows: 1
   :widths: 20 15 65

   * - Parameter
     - Type
     - Description
   * - ``value``
     - string
     - **Required.** Domain, wildcard (``*.example.com``) or IP address
   * - ``type``
     - string
     - ``dns`` or ``ip``. By default ``ip`` for an IP address and ``dns`` for anything else

**Response 200:**

.. code-block:: json

   {
     "identifier": {"type": "dns", "value": "www.example.com"},
     "allowed": false,
     "problems": [
       {
         "rule": "allowlist",
         "type": "urn:ietf:params:acme:error:rejectedIdentifier",
         "detail": "Account is not authorized to request identifier 'www.example.com'"
       }
     ]
   }

``type`` and ``detail`` are the error that the ACME client receives. ``rule`` says where to look:

- ``account``: the account is revoked or deactivated.
- ``policy``: the name is malformed, or ``security.identifier_policy`` refuses it. The other rules
  about the name are then not checked.
- ``allowlist``: no allowed identifier of the account covers the name. Only checked when
  ``enforce_account_allowlist`` is ``true``.
- ``challenge``: no enabled challenge type can validate the name, for example a wildcard without
  ``dns-01``.

``allowed`` only covers these rules. An order can still fail because of a quota, a rate limit, a
failed challenge, a CAA record or the CSR profile.

**Error 400:** ``value`` is missing or ``type`` is invalid.

**Error 404:** no ACME account with that ID.

**POST** ``/api/accounts/{account_id}/revoke``

Revoke one ACME account. Body (optional): ``reason`` (255 characters, on one line) and
``description``. Both are internal: ``reason`` goes to the logs and the audit entry,
``description`` to the audit entry, and the e-mail to the account owner contains neither.
Certificates already issued stay valid, an order already being issued by the CA may still complete, and the place on the EAB stays taken. *admin*

**Error 404:** account not found. **Error 409:** the account is already revoked, or was
deactivated by its client.


ACME Orders
-----------

Start here when a client fails to get its certificate.

**GET** ``/api/orders``

List ACME orders, newest first. *admin, auditor*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``status``
     - string
     - ``pending``, ``ready``, ``processing``, ``valid`` or ``invalid``
   * - ``account_id``
     - UUID
     - Orders of this ACME account
   * - ``domain``
     - string
     - Orders that contain this identifier. The match is exact: ``example.com`` finds neither
       ``www.example.com`` nor ``*.example.com``. An IP address or a Unicode name
       (``bücher.example``) works too.
   * - ``created_before``
     - ISO 8601
     - Orders created before this date (UTC when it has no offset)
   * - ``created_after``
     - ISO 8601
     - Orders created after this date (UTC when it has no offset)
   * - ``limit``
     - integer
     - Maximum results to return (default: 50)
   * - ``offset``
     - integer
     - Offset for pagination

To list the orders that failed since yesterday:

.. code-block:: bash

   curl -H "Authorization: Bearer $TOKEN" \
     "https://acme.example.com/api/orders?status=invalid&created_after=2026-12-28T00:00:00Z"

**Response 200:**

.. code-block:: json

   [
     {
       "id": "220e8400-e29b-41d4-a716-446655440070",
       "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
       "status": "invalid",
       "identifiers": [{"type": "dns", "value": "www.example.com"}],
       "expires": "2027-01-04T09:00:00+00:00",
       "not_before": null,
       "not_after": null,
       "error": {
         "type": "urn:ietf:params:acme:error:unauthorized",
         "detail": "Challenge validation failed"
       },
       "certificate_id": null,
       "replaces": null,
       "profile": null,
       "created_at": "2026-12-28T09:00:00+00:00",
       "updated_at": "2026-12-28T09:01:12+00:00"
     }
   ]

A ``Link`` header points to the next page when there is one.

**Error 400:** a filter, ``limit`` or ``offset`` is invalid.

**GET** ``/api/orders/{order_id}``

Get one order with its authorizations and challenges. The ``error`` of a challenge is the
reason of the last failed validation, and ``retry_count`` tells how many times the server has
tried again. *admin, auditor*

**Response 200:** the fields of the list above, plus ``authorizations``:

.. code-block:: json

   {
     "id": "220e8400-e29b-41d4-a716-446655440070",
     "status": "invalid",
     "authorizations": [
       {
         "id": "440e8400-e29b-41d4-a716-446655440100",
         "identifier": {"type": "dns", "value": "www.example.com"},
         "status": "invalid",
         "wildcard": false,
         "expires": "2027-01-04T09:00:00+00:00",
         "created_at": "2026-12-28T09:00:00+00:00",
         "challenges": [
           {
             "id": "550e8400-e29b-41d4-a716-446655440110",
             "type": "http-01",
             "status": "invalid",
             "error": {
               "type": "urn:ietf:params:acme:error:connection",
               "detail": "Connection refused"
             },
             "retry_count": 3,
             "next_retry_at": null,
             "validated_at": null,
             "updated_at": "2026-12-28T09:01:12+00:00"
           }
         ]
       }
     ]
   }

Challenge tokens are not returned. An ``invalid`` order is final (RFC 8555 §7.1.6): once the
cause is fixed, the client has to create a new one.

**Error 404:** no order with that ID.

**POST** ``/api/orders/{order_id}/cancel``

Cancel an order that is ``pending`` or ``ready``. It becomes ``invalid``, and the client reads in
its ``error`` that an administrator cancelled it. The body may contain a ``description`` for the
audit log. *admin*

The account can still place orders, and its authorizations do not change: a client that retries
gets a new order. To stop it for good, revoke the account.

**Response 200:** the order, with the fields of ``GET /api/orders``.

**Error 404:** no order with that ID.

**Error 409:** the order is ``valid``, ``invalid`` or ``processing``. In the last case the CA may
already be issuing the certificate, so wait for the result and revoke the certificate if needed.


ACME Authorizations
-------------------

An authorization records that an account has proved control of a domain or an IP address. While it is
``valid`` and not expired, new orders of the same account reuse it without another challenge.

**GET** ``/api/accounts/{account_id}/authorizations``

List the authorizations of an account, newest first. *admin, auditor*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``status``
     - string
     - ``pending``, ``valid``, ``invalid``, ``deactivated``, ``expired`` or ``revoked``
   * - ``limit``
     - integer
     - Maximum results to return (default: 50)
   * - ``offset``
     - integer
     - Offset for pagination

**Response 200:**

.. code-block:: json

   [
     {
       "id": "440e8400-e29b-41d4-a716-446655440100",
       "identifier": {"type": "dns", "value": "www.example.com"},
       "status": "valid",
       "wildcard": false,
       "expires": "2027-01-28T09:00:00+00:00",
       "created_at": "2026-12-29T09:00:00+00:00"
     }
   ]

A ``Link`` header points to the next page when there is one. Check ``expires`` as well as
``status``: an authorization can still read ``valid`` for a while after it has expired, but it is no
longer reused. For the challenges, look at the order.

**Error 400:** ``status``, ``limit`` or ``offset`` is invalid.

**Error 404:** no ACME account with that ID.

**POST** ``/api/authorizations/{authorization_id}/deactivate``

Deactivate an authorization, for example when a domain moves to another team. The account has to
pass a challenge again before its next order for that name. The body may contain a ``description``
for the audit log. *admin*

Pending and ready orders that depend on the authorization become ``invalid``. Certificates already
issued stay valid. The account owner is notified by e-mail when notifications are enabled.

This does not ban the name: an account that still controls it can prove so again. To prevent that,
remove the name from the allowed identifiers of the account.

**Response 200:** the authorization with its challenges, as shown in ``GET /api/orders/{order_id}``.

**Error 404:** no authorization with that ID.

**Error 409:** the authorization is neither ``pending`` nor ``valid``.


Certificates
------------

Search, inspect, and bulk-revoke certificates issued by the ACME server.

**GET** ``/api/certificates``

Search and list certificates with filtering and pagination.
*admin, auditor*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``account_id``
     - UUID
     - Filter by ACME account
   * - ``serial``
     - string
     - Filter by serial number (exact match)
   * - ``fingerprint``
     - string
     - Filter by SHA-256 fingerprint (hex)
   * - ``status``
     - string
     - Filter by status (``active``, ``revoked``, ``expired``)
   * - ``domain``
     - string
     - Certificates that contain this name. The match is exact: ``example.com`` finds neither
       ``www.example.com`` nor ``*.example.com``. An IP address or a Unicode name
       (``bücher.example``) works too.
   * - ``eab_kid``
     - string
     - Certificates of the accounts created with this EAB credential
   * - ``public_key_fingerprint``
     - string
     - Certificates issued for this public key (SHA-256 in hexadecimal, see below)
   * - ``expiring_before``
     - ISO 8601
     - Find certificates expiring before this date
   * - ``issued_before``
     - ISO 8601
     - Certificates whose validity starts before this date (UTC when it has no offset)
   * - ``issued_after``
     - ISO 8601
     - Certificates whose validity starts after this date (UTC when it has no offset)
   * - ``limit``
     - integer
     - Maximum results to return (default: 50)
   * - ``offset``
     - integer
     - Offset for pagination

**Response 200:**

.. code-block:: json

   [
     {
       "id": "110e8400-e29b-41d4-a716-446655440060",
       "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
       "order_id": "220e8400-e29b-41d4-a716-446655440070",
       "serial_number": "01A2B3C4D5E6F7",
       "fingerprint": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
       "public_key_fingerprint": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
       "not_before": "2025-06-15T10:00:00Z",
       "not_after": "2025-09-13T10:00:00Z",
       "revoked_at": null,
       "revocation_reason": null,
       "san_values": ["example.com", "www.example.com"],
       "created_at": "2025-06-15T10:00:00Z"
     },
     {
       "id": "110e8400-e29b-41d4-a716-446655440061",
       "account_id": "dd0e8400-e29b-41d4-a716-446655440031",
       "order_id": "220e8400-e29b-41d4-a716-446655440071",
       "serial_number": "02B3C4D5E6F7A8",
       "fingerprint": "b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3",
       "public_key_fingerprint": "60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752",
       "not_before": "2025-05-01T08:00:00Z",
       "not_after": "2025-07-30T08:00:00Z",
       "revoked_at": "2025-06-10T16:30:00Z",
       "revocation_reason": "keyCompromise",
       "san_values": ["api.internal.corp"],
       "created_at": "2025-05-01T08:00:00Z"
     }
   ]

**Pagination:** Uses ``Link`` header with offset-based pagination:

.. code-block:: text

   Link: <https://acme.example.com/api/certificates?limit=50&offset=50>; rel="next"

**When a private key has leaked,** every certificate issued for that key has to go, including
renewals that kept the key. Compute the fingerprint of the public key from the key itself or from
any of its certificates:

.. code-block:: bash

   openssl pkey -in leaked.key -pubout -outform DER | openssl dgst -sha256
   openssl x509 -in cert.pem -noout -pubkey | openssl pkey -pubin -outform DER | openssl dgst -sha256

Then search with ``public_key_fingerprint``, and pass the same value in the ``filter`` of
``POST /api/certificates/bulk-revoke`` to revoke what you found. ``public_key_fingerprint`` is
``null`` for certificates issued by versions of ACMEEH that did not record it yet, and the search
cannot find those.

**Error 400:** a filter, ``limit`` or ``offset`` is invalid.

**GET** ``/api/certificates/export``

Download every matching certificate in one response, for an inventory or a CMDB.
*admin, auditor*

It takes the filters of ``GET /api/certificates`` but not ``limit`` and ``offset``, and ``format``:

``ndjson`` (default)
   One JSON object per line, with the fields of ``GET /api/certificates``.

``csv``
   The same fields, after a header line. The names of ``san_values`` are separated by spaces.

.. code-block:: bash

   curl -fOJ -H "Authorization: Bearer $TOKEN" \
     "https://acme.example.com/api/certificates/export?format=csv&status=active"

The newest certificates come first and the PEM chains are left out. The number of certificates is not
limited. The server sends them as it reads them, so if the database fails halfway the transfer stops
before its end. ``curl`` then exits with code 18, except behind a proxy that speaks HTTP/1.0 to ACMEEH,
which nginx does unless ``proxy_http_version`` is ``1.1``: that proxy passes the cut file on as if it were
complete. Compare what you received with the ``X-Total-Count`` header, the number of matching
certificates when the export began. With ``status=active``, a certificate that is revoked or expires
during the export is still in it.

With ``sync`` workers an export that lasts longer than ``server.timeout`` is cut in the same way; use
``gthread`` workers or narrower filters.

The audit log records the export under ``export_certificates``.

**GET** ``/api/certificates/{serial}``

Get a specific certificate by serial number. *admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "id": "110e8400-e29b-41d4-a716-446655440060",
     "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
     "order_id": "220e8400-e29b-41d4-a716-446655440070",
     "serial_number": "01A2B3C4D5E6F7",
     "fingerprint": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
     "public_key_fingerprint": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
     "not_before": "2025-06-15T10:00:00Z",
     "not_after": "2025-09-13T10:00:00Z",
     "revoked_at": null,
     "revocation_reason": null,
     "san_values": ["example.com", "www.example.com"],
     "created_at": "2025-06-15T10:00:00Z"
   }

**Error 404:** Certificate not found.

**GET** ``/api/certificates/{serial}/pem``

Download the certificate chain that the ACME client received, leaf certificate first. It works
for revoked and expired certificates too. ACMEEH never sees private keys, so there is none in
the response. *admin, auditor*

.. code-block:: bash

   curl -H "Authorization: Bearer $TOKEN" \
     https://acme.example.com/api/certificates/01A2B3C4D5E6F7/pem | openssl x509 -noout -text

**Response 200:** PEM text, with the content type ``application/pem-certificate-chain``.

**Error 404:** Certificate not found.

**GET** ``/api/certificates/by-fingerprint/{fingerprint}``

Look up a certificate by its SHA-256 fingerprint (hex-encoded).
*admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "id": "110e8400-e29b-41d4-a716-446655440060",
     "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
     "order_id": "220e8400-e29b-41d4-a716-446655440070",
     "serial_number": "01A2B3C4D5E6F7",
     "fingerprint": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
     "public_key_fingerprint": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
     "not_before": "2025-06-15T10:00:00Z",
     "not_after": "2025-09-13T10:00:00Z",
     "revoked_at": null,
     "revocation_reason": null,
     "san_values": ["example.com", "www.example.com"],
     "created_at": "2025-06-15T10:00:00Z"
   }

**Error 404:** No certificate found with the given fingerprint.

**GET** ``/api/certificates/by-id/{certificate_id}``

Look up a certificate by its ID. This is the ``certificate_id`` that ``GET /api/orders/{order_id}``
returns, so use it to go from an order to the certificate it produced. *admin, auditor*

**Response 200:** the certificate, as returned by ``GET /api/certificates/{serial}``.

**Error 404:** no certificate with that ID.

**POST** ``/api/certificates/{serial}/revoke``

Revoke one certificate. For several at once, use ``POST /api/certificates/bulk-revoke``. *admin*

.. code-block:: json

   {
     "reason": 4,
     "description": "INC-1234: replaced by a new certificate"
   }

Both fields are optional. ``reason`` is an RFC 5280 code, with the same restrictions as in
``bulk-revoke``. The CA is told, the hooks run, and the account owner is notified by e-mail when
notifications are enabled.

**Response 200:** the revoked certificate, as returned by ``GET /api/certificates/{serial}``.

**Error 400:** the reason code is not accepted.

**Error 404:** no certificate with that serial number. Write it as the API shows it.

**Error 409:** the certificate is already revoked.

**Error 503:** the external CA could not revoke the certificate. It is still valid; try again
later.

**POST** ``/api/certificates/bulk-revoke``

Revoke multiple certificates at once using flexible filter criteria. Supports a dry-run mode
to preview which certificates would be affected before committing.
*admin*

**Request body:**

.. code-block:: json

   {
     "filter": {
       "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
       "serial_numbers": ["01A2B3C4D5E6F7", "02B3C4D5E6F7A8"],
       "domain": "example.com",
       "issued_before": "2025-06-01T00:00:00Z",
       "issued_after": "2025-01-01T00:00:00Z"
     },
     "reason": 4,
     "dry_run": false
   }

All filter fields are optional and can be combined. At least one filter field must be provided.
The filter also takes ``expiring_before``, ``public_key_fingerprint`` and ``eab_kid``. These
three and ``domain`` have the same meaning as in ``GET /api/certificates``. Only certificates that are neither revoked nor expired are considered.
The ``reason`` field uses RFC 5280 revocation reason codes:

.. list-table::
   :header-rows: 1

   * - Code
     - Reason
   * - 0
     - unspecified
   * - 1
     - keyCompromise
   * - 2
     - cACompromise
   * - 3
     - affiliationChanged
   * - 4
     - superseded
   * - 5
     - cessationOfOperation
   * - 9
     - privilegeWithdrawn
   * - 10
     - aACompromise

``6`` (certificateHold) and ``8`` (removeFromCRL) are refused: a revocation is permanent here
and removeFromCRL only exists in delta CRLs (RFC 5280 §5.3.1).

**Response 200 (dry_run=true):**

.. code-block:: json

   {
     "dry_run": true,
     "matching_certificates": 5,
     "serial_numbers": [
       "01A2B3C4D5E6F7",
       "02B3C4D5E6F7A8",
       "03C4D5E6F7A8B9",
       "04D5E6F7A8B9CA",
       "05E6F7A8B9CADB"
     ]
   }

**Response 200 (dry_run=false):**

.. code-block:: json

   {
     "revoked": 5,
     "errors": [],
     "total_matched": 5,
     "remaining": 0
   }

One request handles at most 10,000 certificates, the most recent first. It also starts no new
revocation after 15 seconds, or after half of ``server.timeout`` if that is shorter, because gunicorn
kills a sync worker that takes longer than ``server.timeout``. ``matching_certificates``,
``total_matched`` and ``confirm_count`` always count every match; ``remaining`` is the number of
certificates that the request did not get to. Send the request again, with the new count in
``confirm_count``, until ``remaining`` is 0. ``acmeeh-admin`` does this for you. Certificates listed
in ``errors`` still match, so they count again in the next request.

If some certificates fail to revoke, they are listed in the ``errors`` array:

.. code-block:: json

   {
     "revoked": 3,
     "errors": [
       {"serial_number": "04D5E6F7A8B9CA", "error": "already revoked"},
       {"serial_number": "05E6F7A8B9CADB", "error": "CA backend error"}
     ],
     "total_matched": 5,
     "remaining": 0
   }

**Error 400:** Missing ``filter`` field, empty filter object, or invalid reason code.

**Error 409:** more than 100 certificates match and ``confirm_count`` is missing or wrong.

**POST** ``/api/certificates/request-renewal``

Ask the ACME clients to renew certificates now, for instance before you revoke them or when the CA
chain changes. The certificates stay valid. *admin*

The request reaches the clients through :rfc:`9773` (ARI), so it needs ``ari.enabled``. From then on
the suggested renewal window of these certificates starts at the time of the request and lasts one
hour, or half of the time left before they expire if that is shorter; a client that asks later sees a window in the past, which also means "renew now". Clients only
notice at their next check, up to ``ari.retry_after_seconds`` later (6 hours by default), and some
check only once a day. A client without ARI support never notices: contact its owner.

**Request body:**

.. code-block:: json

   {
     "filter": {"issued_before": "2025-06-01T00:00:00Z"},
     "dry_run": false,
     "confirm_count": 120,
     "description": "New intermediate CA"
   }

``filter`` works as in ``bulk-revoke``. When more than 100 certificates match, ``confirm_count`` has
to be their exact number, which a dry run gives you. ``description`` is optional and goes to the audit
log, under ``request_renewal``.

**Response 200:**

.. code-block:: json

   {
     "requested": 120
   }

With ``dry_run`` the response has the same fields as a dry run of ``bulk-revoke``, and nothing changes.

You cannot withdraw a request. Sending it again moves the window to the current time. The date is in
the ``renewal_requested_at`` field of the certificate, which stays set after the renewal because the
new certificate is a separate one. To follow the progress, search for the new certificates.

**Error 400:** the filter is missing, empty or not valid.

**Error 409:** more than 100 certificates match and ``confirm_count`` is missing or wrong.

**Error 503:** ARI is disabled, or the database schema is out of date.


Notifications
-------------

View and manage notification delivery. Notifications are sent for events such as certificate
expiration warnings, revocations, and other administrative events.

**GET** ``/api/notifications``

List notifications with filtering and pagination. *admin*

**Query parameters:**

.. list-table::
   :header-rows: 1

   * - Parameter
     - Type
     - Description
   * - ``status``
     - string
     - Filter by status (``pending``, ``sent``, ``failed``)
   * - ``limit``
     - integer
     - Maximum results to return (default: 50)
   * - ``offset``
     - integer
     - Offset for pagination

**Response 200:**

.. code-block:: json

   [
     {
       "id": "330e8400-e29b-41d4-a716-446655440080",
       "notification_type": "expiration_warning",
       "recipient": "admin@example.com",
       "subject": "Certificate expiring: example.com",
       "status": "sent",
       "account_id": "dd0e8400-e29b-41d4-a716-446655440030",
       "error_detail": null,
       "retry_count": 0,
       "created_at": "2025-06-15T06:00:00Z",
       "sent_at": "2025-06-15T06:00:05Z"
     },
     {
       "id": "330e8400-e29b-41d4-a716-446655440081",
       "notification_type": "revocation_succeeded",
       "recipient": "ops@example.com",
       "subject": "Certificate revoked: api.internal.corp",
       "status": "failed",
       "account_id": "dd0e8400-e29b-41d4-a716-446655440031",
       "error_detail": "SMTP connection timeout",
       "retry_count": 3,
       "created_at": "2025-06-10T16:30:00Z",
       "sent_at": null
     }
   ]

**POST** ``/api/notifications/retry``

Retry all failed notifications. Resets the retry count and re-queues failed notifications
for delivery. *admin*

**Response 200:**

.. code-block:: json

   {
     "retried": 5
   }

**POST** ``/api/notifications/{notification_id}/retry``

Send one failed notification again, right away and even if it has used up its automatic retries.
*admin*

**Response 200:** the notification, as shown in the list. Check its ``status``: ``sent`` when the
mail server took the message, ``failed`` when it did not. The reason is then in the server logs.

**Error 404:** no notification with that ID.

**Error 409:** the notification is not in the ``failed`` state, or it is being sent right now.

**Error 503:** notifications or SMTP are disabled in the server configuration.

**POST** ``/api/notifications/test``

Send a test message to your own address, the one that ``GET /api/me`` shows, to check the SMTP
settings. The request takes no body and you cannot choose another recipient. ``smtp.cc`` and
``smtp.bcc`` get no copy. *admin*

**Response 200:** the mail server accepted the message. It can still be lost later or end up in the
spam folder.

.. code-block:: json

   {
     "recipient": "admin@example.com"
   }

The message does not show up in ``GET /api/notifications`` and is never retried. The result is in
the audit log, under ``test_notification``.

**Error 502:** the message could not be sent. ``detail`` gives the reason, such as a refused
connection, an untrusted certificate or a wrong password.

**Error 503:** notifications or SMTP are disabled in the server configuration.

**POST** ``/api/notifications/purge``

Purge old notifications older than the specified number of days.
*admin*

**Request body (optional):**

.. code-block:: json

   {
     "days": 30
   }

If omitted, defaults to 30 days.

**Response 200:**

.. code-block:: json

   {
     "purged": 100
   }

**Error 400:** ``days`` must be at least 1.


CRL Management
--------------

Manage the Certificate Revocation List. Requires ``crl.enabled: true`` in the server
configuration.

**GET** ``/api/crl``

Get the state of the CRL without rebuilding it. *admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "last_rebuild": 412.7,
     "stale": false,
     "error": null,
     "revoked_count": 12
   }

``last_rebuild`` is the number of seconds since the process that answers last built or refreshed
its copy of the CRL, or ``null`` when it has none yet. ``stale`` becomes ``true`` when that age
exceeds twice ``crl.rebuild_interval_seconds``. Every server process has its own copy, so two
calls in a row can return different ages.

**Error 503:** CRL subsystem is not enabled in the server configuration.

**POST** ``/api/crl/rebuild``

Force an immediate CRL rebuild. Returns the current CRL health status after rebuild.
*admin*

**Response 200:** CRL health status object with details about the rebuilt CRL.

**Error 503:** CRL subsystem is not enabled in the server configuration.


Statistics and System Status
----------------------------

**GET** ``/api/stats``

Count the accounts, orders and certificates in the database. *admin, auditor*

**Response 200:**

.. code-block:: json

   {
     "accounts": {"valid": 42, "deactivated": 3, "revoked": 1},
     "orders": {"pending": 2, "ready": 0, "processing": 1, "valid": 1310, "invalid": 57},
     "certificates": {
       "total": 1310,
       "active": 180,
       "revoked": 12,
       "expired": 1118,
       "expiring_7_days": 4,
       "expiring_30_days": 61
     }
   }

``active``, ``revoked`` and ``expired`` add up to ``total``. A revoked certificate stays in
``revoked`` after it expires, whereas ``GET /api/certificates?status=expired`` also lists it.
The two ``expiring`` counts are included in ``active``, and the 30 day count includes the 7 day
one. Order counts only cover the orders still in the database.

Every call counts the rows again. For graphs, scrape the metrics endpoint instead.

**GET** ``/api/stats/timeseries``

Count the orders and certificates of each day, for a report or a chart. *admin, auditor*

``since`` and ``until`` are dates (``YYYY-MM-DD``), both included. The default is the last 30 days and
the longest period is 366 days. A day runs from midnight to midnight UTC. ``until`` can be in the
future, to see how many certificates will expire.

**Response 200:**

.. code-block:: json

   {
     "since": "2026-12-29",
     "until": "2026-12-30",
     "days": [
       {
         "date": "2026-12-29",
         "orders_created": 51,
         "orders_failed": 2,
         "certificates_issued": 48,
         "certificates_revoked": 0,
         "certificates_expiring": 12
       },
       {
         "date": "2026-12-30",
         "orders_created": 17,
         "orders_failed": 0,
         "certificates_issued": 17,
         "certificates_revoked": 1,
         "certificates_expiring": 9
       }
     ]
   }

``orders_failed`` are the orders created on that day that are ``invalid`` now, canceled ones included.
``certificates_expiring`` leaves out revoked certificates; for a past day it is the number that
expired.

The counts come from the rows still in the database. The retention cleanup deletes old invalid orders
(after ``retention.invalid_order_max_age_days``, 30 by default), so both order counts are too low for
older days.

**Error 400:** a date is not valid, ``since`` is after ``until`` or the period is too long.

**GET** ``/api/system/status``

Get the version and the internal state of the server. ``/healthz`` is public and only says
whether each subsystem works; this endpoint gives the details. *admin*

**Response 200:**

.. code-block:: json

   {
     "version": "2.6.1",
     "hostname": "acme-node-1",
     "pid": 4121,
     "shutting_down": false,
     "ca": {"backend": "internal", "circuit_breaker": "closed"},
     "database_pool": {
       "health": "healthy",
       "available": 8,
       "waiting": 0,
       "size": 10,
       "max": 20
     },
     "workers": {
       "challenge_worker": "running",
       "cleanup_worker": "running",
       "control_worker": "running",
       "expiration_worker": "running",
       "notification_retry_worker": "running"
     },
     "hooks": {
       "dispatched": 42,
       "errors": 1,
       "loaded": [
         {
           "class": "mycompany.hooks.CmdbHook",
           "events": ["certificate.issuance", "certificate.revocation"],
           "dispatched": 42,
           "errors": 1
         }
       ]
     }
   }

.. note::

   The answer describes one process: the one named by ``hostname`` and ``pid``. With several
   gunicorn workers or nodes, repeat the call to see the others.

``circuit_breaker`` is ``closed`` when the CA is used normally, ``open`` when signing is suspended
after repeated failures, and ``half_open`` while one request tests the CA again. An open breaker
only changes state when a signing or revocation request arrives.

``health`` is ``healthy``, ``pressure`` (three free connections or fewer) or ``critical`` (none
free and requests waiting). A worker is ``running``, ``stopped``, ``not_started``, or
``disabled`` in the configuration.

``hooks`` counts the hook calls that ended since the process started. ``errors`` are the calls that
failed after all their retries; the server log has the reasons. A call that hangs is in neither
count. Disabled hooks are not listed.

The hooks that come with ACMEEH (audit webhook, audit syslog and CT) handle their own failures: they
write them to the server log and ``errors`` stays at 0. A hook of yours is counted when it raises an
exception.

**GET** ``/api/system/config``

Get the settings that the server uses, defaults included. *admin*

**Response 200** (shortened):

.. code-block:: json

   {
     "hostname": "acme-1",
     "pid": 4242,
     "settings": {
       "logging": {"level": "INFO", "format": "json"},
       "ca": {
         "backend": "external",
         "external": {"sign_url": "https://ca.example.com/sign", "auth_header": "Authorization"}
       }
     },
     "hidden": ["admin_api.token_secret", "ca.external.auth_value", "database.password"]
   }

``settings`` has the structure of the configuration file, except that the ``class`` of a hook is
called ``class_path``. URLs are shown without their login and query string. ``hidden`` lists the
settings that are left out: passwords, keys and tokens, the free-form ``config`` of hooks and
challenge handlers, and the URLs that often contain a secret (audit webhook, outgoing proxy). A
setting is listed there whether or not it has a value.

As with ``GET /api/system/status``, the answer comes from one process of one node. The nodes of a
cluster each read their own file, so ask every node when you compare them.

**POST** ``/api/system/reload``

Read the configuration file again and apply what can change without a restart: ``logging.level``,
``security.rate_limits`` (unless the backend changes) and ``notifications``. *admin*

Every process of every node does it. The one that answers applies the changes first, and the others
follow within about 5 seconds. Each node reads its own file, so update the file on all of them
before you call this endpoint. On Windows, where ``SIGHUP`` does not exist, this is the only way to
reload.

The body may have a ``description`` for the audit log, where the action is ``reload_config``.

**Response 200:**

.. code-block:: json

   {
     "applied": ["logging.level=DEBUG"],
     "restart_required": ["database"]
   }

``restart_required`` lists the sections that differ from the running configuration and need a restart.
Both lists describe the process that answers. For the others, look at their log or at
``GET /api/system/config``.

**Error 409:** the file cannot be read or is not valid. No process changes anything. The reason is
only in the server log because it may quote the file. A node whose own file is not valid keeps its
settings and logs the error.

**POST** ``/api/ca/circuit-breaker/reset``

Close the CA circuit breaker, so that the server calls the CA again without waiting for
``ca.circuit_breaker_recovery_timeout``. *admin*

The breaker opens after several CA failures in a row and then refuses to sign or revoke for a while.
Use this endpoint once the CA works again; ``POST /api/ca/test-sign`` can tell. If the CA still fails,
the breaker opens again after ``ca.circuit_breaker_failure_threshold`` failures.

Each process has its own breaker. The one that answers is reset first and the others follow within
about 5 seconds, on every node.

The body may have a ``description`` for the audit log, where the action is ``reset_circuit_breaker``.

**Response 200:**

.. code-block:: json

   {
     "previous_state": "open",
     "state": "closed"
   }

Both values describe the process that answers. ``previous_state`` can be ``closed`` while the breaker
of another process was open.

**POST** ``/api/ca/test-sign``

Ask the CA to sign a certificate for ``test.acmeeh.internal``, valid for one day and with the
``default`` profile of ``ca.profiles``, to check that issuance works. Same test as ``acmeeh ca test-sign``. *admin*

.. code-block:: json

   {"confirm": true}

.. warning::

   The CA issues a real certificate each time, which may count against a quota or be billed.
   ACMEEH does not store it: it will not show up in ``GET /api/certificates`` and cannot be
   revoked from here. Its private key is thrown away at once. The serial number is kept in the
   audit log.

**Response 200:**

.. code-block:: json

   {
     "backend": "internal",
     "serial_number": "1f9a03c7",
     "not_before": "2026-12-29T09:00:00+00:00",
     "not_after": "2026-12-30T09:00:00+00:00",
     "duration_ms": 38
   }

The test ignores the circuit breaker. It reaches the CA even when the breaker is open, and its
result does not open or close it.

**Error 400:** ``confirm`` is not ``true``.

**Error 409:** the backend issues in the background (``acme_proxy``), which can take minutes. Use
the command line for that one.

**Error 502:** the CA refused, could not be reached, or returned a certificate that an order would
not accept (wrong key, wrong name or wrong dates). The reason is in ``detail``.


Maintenance Mode
----------------

Toggle maintenance mode for the ACME server. When maintenance mode is enabled, new order
and pre-authorization requests return ``503 Service Unavailable`` with a ``Retry-After``
header. In-progress operations (order finalization, challenge validation, certificate
downloads, account operations) are allowed to complete. The Admin API remains accessible
during maintenance.

**GET** ``/api/maintenance``

Get the current maintenance mode status. *admin*

**Response 200:**

.. code-block:: json

   {
     "maintenance_mode": false
   }

**POST** ``/api/maintenance``

Enable or disable maintenance mode. When enabled, new order and pre-authorization
requests return ``503 Service Unavailable`` to clients while in-progress operations
(order finalization, challenge validation, certificate downloads) are allowed to complete.
The Admin API remains fully accessible. *admin*

**Request body:**

.. code-block:: json

   {
     "enabled": true
   }

**Response 200:**

.. code-block:: json

   {
     "maintenance_mode": true
   }

To disable maintenance mode:

.. code-block:: json

   {
     "enabled": false
   }

**Response 200:**

.. code-block:: json

   {
     "maintenance_mode": false
   }

**Error 400:** Missing ``enabled`` field.


Error Responses
---------------

Admin API errors are returned as JSON objects with an appropriate HTTP status code:

.. code-block:: json

   {
     "error": "Unauthorized",
     "message": "Invalid or expired token"
   }

Common error status codes:

.. list-table::
   :header-rows: 1

   * - Status
     - Meaning
   * - ``400``
     - Bad Request --- missing or invalid fields in the request body
   * - ``401``
     - Unauthorized --- missing, invalid, or expired bearer token
   * - ``403``
     - Forbidden --- authenticated but insufficient role for this endpoint
   * - ``404``
     - Not Found --- requested resource does not exist
   * - ``429``
     - Too Many Requests --- rate limit exceeded (login endpoint)
   * - ``503``
     - Service Unavailable --- required subsystem not enabled (e.g., CRL)
