## Default Permission

Commands of `plugin:osi-store|*` for the Hub window. Studio windows do not get this set: the host
grants each studio only what its signed `osi-app.json` declares. No command changes the vault root,
the privacy tier or the strict-offline switch.

#### This default permission set includes the following:

- `allow-store-list-installed`
- `allow-store-preview-permission-diff`
- `allow-store-install-verified`
- `allow-store-rollback-app`
- `allow-store-get-window-isolation-policy`
- `allow-proxy-eln-request`
- `allow-proxy-ollama-request`
- `allow-connect-inspect-clients`
- `allow-connect-run`

## Permission Table

<table>
<tr>
<th>Identifier</th>
<th>Description</th>
</tr>


<tr>
<td>

`osi-store:allow-connect-inspect-clients`

</td>
<td>

Enables the connect_inspect_clients command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-connect-inspect-clients`

</td>
<td>

Denies the connect_inspect_clients command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-connect-run`

</td>
<td>

Enables the connect_run command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-connect-run`

</td>
<td>

Denies the connect_run command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-proxy-eln-request`

</td>
<td>

Enables the proxy_eln_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-proxy-eln-request`

</td>
<td>

Denies the proxy_eln_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-proxy-ollama-request`

</td>
<td>

Enables the proxy_ollama_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-proxy-ollama-request`

</td>
<td>

Denies the proxy_ollama_request command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-store-get-window-isolation-policy`

</td>
<td>

Enables the store_get_window_isolation_policy command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-store-get-window-isolation-policy`

</td>
<td>

Denies the store_get_window_isolation_policy command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-store-install-verified`

</td>
<td>

Enables the store_install_verified command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-store-install-verified`

</td>
<td>

Denies the store_install_verified command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-store-list-installed`

</td>
<td>

Enables the store_list_installed command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-store-list-installed`

</td>
<td>

Denies the store_list_installed command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-store-preview-permission-diff`

</td>
<td>

Enables the store_preview_permission_diff command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-store-preview-permission-diff`

</td>
<td>

Denies the store_preview_permission_diff command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:allow-store-rollback-app`

</td>
<td>

Enables the store_rollback_app command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`osi-store:deny-store-rollback-app`

</td>
<td>

Denies the store_rollback_app command without any pre-configured scope.

</td>
</tr>
</table>
