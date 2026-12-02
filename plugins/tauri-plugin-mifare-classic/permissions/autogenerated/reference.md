## Default Permission

Read-only access: status, scanning, reading blocks/sectors/NDEF and the pure helpers.
Writes are opt-in through the `writer` set.

#### This default permission set includes the following:

- `allow-status`
- `allow-open-settings`
- `allow-scan`
- `allow-cancel-scan`
- `allow-read-block`
- `allow-read-sector`
- `allow-dump`
- `allow-read-value`
- `allow-ndef-read`
- `allow-decode-access-bits`
- `allow-decode-trailer`
- `allow-build-trailer`
- `allow-default-keys`
- `allow-register-listener`
- `allow-remove-listener`

## Permission Table

<table>
<tr>
<th>Identifier</th>
<th>Description</th>
</tr>


<tr>
<td>

`mifare-classic:allow-build-trailer`

</td>
<td>

Enables the build_trailer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-build-trailer`

</td>
<td>

Denies the build_trailer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-cancel-scan`

</td>
<td>

Enables the cancel_scan command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-cancel-scan`

</td>
<td>

Denies the cancel_scan command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-decode-access-bits`

</td>
<td>

Enables the decode_access_bits command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-decode-access-bits`

</td>
<td>

Denies the decode_access_bits command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-decode-trailer`

</td>
<td>

Enables the decode_trailer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-decode-trailer`

</td>
<td>

Denies the decode_trailer command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-default-keys`

</td>
<td>

Enables the default_keys command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-default-keys`

</td>
<td>

Denies the default_keys command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-dump`

</td>
<td>

Enables the dump command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-dump`

</td>
<td>

Denies the dump command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-ndef-read`

</td>
<td>

Enables the ndef_read command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-ndef-read`

</td>
<td>

Denies the ndef_read command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-ndef-write`

</td>
<td>

Enables the ndef_write command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-ndef-write`

</td>
<td>

Denies the ndef_write command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-open-settings`

</td>
<td>

Enables the open_settings command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-open-settings`

</td>
<td>

Denies the open_settings command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-read-block`

</td>
<td>

Enables the read_block command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-read-block`

</td>
<td>

Denies the read_block command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-read-sector`

</td>
<td>

Enables the read_sector command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-read-sector`

</td>
<td>

Denies the read_sector command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-read-value`

</td>
<td>

Enables the read_value command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-read-value`

</td>
<td>

Denies the read_value command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-register-listener`

</td>
<td>

Enables the register_listener command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-register-listener`

</td>
<td>

Denies the register_listener command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-remove-listener`

</td>
<td>

Enables the remove_listener command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-remove-listener`

</td>
<td>

Denies the remove_listener command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-scan`

</td>
<td>

Enables the scan command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-scan`

</td>
<td>

Denies the scan command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-status`

</td>
<td>

Enables the status command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-status`

</td>
<td>

Denies the status command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-value-op`

</td>
<td>

Enables the value_op command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-value-op`

</td>
<td>

Denies the value_op command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-write-block`

</td>
<td>

Enables the write_block command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-write-block`

</td>
<td>

Denies the write_block command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:allow-write-value`

</td>
<td>

Enables the write_value command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:deny-write-value`

</td>
<td>

Denies the write_value command without any pre-configured scope.

</td>
</tr>

<tr>
<td>

`mifare-classic:writer`

</td>
<td>

Allows writing blocks, value blocks and NDEF messages.

</td>
</tr>
</table>
