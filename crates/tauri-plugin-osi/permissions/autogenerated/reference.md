## Default Permission

Least-privilege capability permissions for `plugin:osi|*`.
Intentionally omits any `vault_set_root` or privacy/strict-offline downgrade commands so
mounted studio webviews cannot escape the OSI Vault or weaken privacy enforcement.

#### This default permission set includes the following:

- `allow-get-default-vault-root`
- `allow-resolve-vault-path`
- `allow-read-vault-summary`
- `allow-accept-handoff`
- `allow-write-handoff`
- `allow-validate-design`
- `allow-record-review`
- `allow-get-privacy-tier`
- `allow-request-thumbnail-approval`
- `allow-get-job-status`
- `allow-list-projects`
- `allow-init-project`
- `allow-list-runs`
- `allow-read-ledger-entries`

## Permission Table

<table>
<tr>
<th>Identifier</th>
<th>Description</th>
</tr>


<tr>
<td>

`osi:allow-accept-handoff`

</td>
<td>

Enables the accept_handoff command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-accept-handoff`

</td>
<td>

Denies the accept_handoff command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-get-default-vault-root`

</td>
<td>

Enables the get_default_vault_root command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-get-default-vault-root`

</td>
<td>

Denies the get_default_vault_root command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-get-job-status`

</td>
<td>

Enables the get_job_status command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-get-job-status`

</td>
<td>

Denies the get_job_status command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-get-privacy-tier`

</td>
<td>

Enables the get_privacy_tier command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-get-privacy-tier`

</td>
<td>

Denies the get_privacy_tier command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-init-project`

</td>
<td>

Enables the init_project command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-init-project`

</td>
<td>

Denies the init_project command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-list-projects`

</td>
<td>

Enables the list_projects command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-list-projects`

</td>
<td>

Denies the list_projects command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-list-runs`

</td>
<td>

Enables the list_runs command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-list-runs`

</td>
<td>

Denies the list_runs command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-read-ledger-entries`

</td>
<td>

Enables the read_ledger_entries command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-read-ledger-entries`

</td>
<td>

Denies the read_ledger_entries command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-read-vault-summary`

</td>
<td>

Enables the read_vault_summary command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-read-vault-summary`

</td>
<td>

Denies the read_vault_summary command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-record-review`

</td>
<td>

Enables the record_review command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-record-review`

</td>
<td>

Denies the record_review command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-request-thumbnail-approval`

</td>
<td>

Enables the request_thumbnail_approval command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-request-thumbnail-approval`

</td>
<td>

Denies the request_thumbnail_approval command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-resolve-vault-path`

</td>
<td>

Enables the resolve_vault_path command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-resolve-vault-path`

</td>
<td>

Denies the resolve_vault_path command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-validate-design`

</td>
<td>

Enables the validate_design command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-validate-design`

</td>
<td>

Denies the validate_design command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:allow-write-handoff`

</td>
<td>

Enables the write_handoff command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi:deny-write-handoff`

</td>
<td>

Denies the write_handoff command without any pre-configured scope.

</td>
</tr>
</table>
