# `toxcore` security audit

Date: 2026-12-20. Branch: `array-params`, commit `13eae36b0`.

We audited all 59 `toxcore/*.c` files (read in full) and all 41
`toxcore/events/*.c` files. Of the event files, we read `events_alloc.c` and 7
others in full, and checked the 40 generated files by script for destructor
frees, error-path cleanup, pack/unpack field counts and order, fixed-array
sizes, assertions, and mutex unlock/relock around dispatch. We did not audit
`toxav/`, `toxencryptsave/`, or `other/`. Paths are relative to `toxcore/`, and
struct sizes are for x86-64 Linux.

We treat network peers, TCP relays, friends, conference peers, and new group
chat (NGC) peers and founders as untrusted. Savedata and imported `GC_State`
blobs (from the private group-restore API) are tagged as such and matter only
when loaded from an untrusted source. Callbacks from both `tox_iterate` and the
events API are buffered in `tox_iterate_internal` (`tox.c:1274`) and dispatched
afterwards, so no finding depends on user-callback re-entrancy.

We found no remote heap out-of-bounds write or use-after-free. There are 35
security findings: 8 High, 12 Medium, and 15 Low. Six High findings are in NGC.
H3 and H4 affect the shared TCP relay layer, and we tested H4 through NGC.
Non-security bugs follow Verification and are outside this review.

## High

### H1. NGC all-zero shared key bypass

Network (knowing the target group public key, announced for public groups) /
group peer. `group_chats.c:6230-6273, 6394-6407`.

`session_keys->shared_key` starts zeroed and stays zero for `peers[0]` (self,
where `confirmed` is true). `handle_gc_lossless_packet` accepts
`GP_HS_RESPONSE_ACK` before key derivation and never rejects self. Encrypting
`GP_HS_RESPONSE_ACK` under the all-zero key sets `handshaked` to true on self
or an unhandshaked peer. Both `handle_gc_lossless_packet` and
`handle_gc_lossy_packet` gate all other packet types on `handshaked`.

Fix: track key derivation explicitly and reject `peers[0]` as a remote sender
in both handlers.

### H2. Uninitialised stack read of `Mod_Sanction_Creds`

Group peer / untrusted `GC_State`.
`group_chats.c:3194-3245, 4402-4422, 8302-8327`.

`sanctions_list_unpack` intentionally returns the entry count without writing
`creds` when trailing credentials are absent
(`group_moderation_test.cc:295-314`). `handle_gc_sanctions_list`,
`validate_unpack_observer_entry`, and `restore_gc_sanctions_list` leave `creds`
uninitialised and omit a `MOD_SANCTIONS_CREDS_SIZE` length check. All three
branch on uninitialised stack bytes (undefined behaviour). In
`validate_unpack_observer_entry`, zeroed stack bytes cause an early return.

### H3. Unbounded TCP relay sockets

Friend / group peer / network.
`TCP_connection.c:1378-1391, 1440-1472, 1725-1744`;
`friend_connection.c:347-364`.

Three gaps allow socket and file-descriptor exhaustion:

- `add_tcp_relay_connection` opens a relay socket before checking whether all
  `MAX_FRIEND_TCP_CONNECTIONS` (6) slots for the peer are full, and leaks the
  socket on failure. Inbound NGC handshake requests also call it at
  `group_chats.c:5962` (untested path).
- Before a crypto connection exists, `tcp_relay_node_callback` forwards relays
  from friend DHT-key announcements to `add_tcp_relay_global` without a cap.
  There is no total limit in `add_tcp_relay_global`.
- `kill_nonused_tcp` counts only connected relays and leaves pending
  `TCP_CONN_VALID` sockets open until the 10 s `TCP_CONNECTION_TIMEOUT`.

Fix: check for a free slot before opening a socket, cap relays added by
`tcp_relay_node_callback` (e.g. `RECOMMENDED_FRIEND_TCP_CONNECTIONS`, 3), and
enforce a total relay cap covering pending sockets.

### H4. Peer-supplied TCP relays allow private and loopback IPs

Group peer. `group_chats.c:2120-2147`; `TCP_connection.c:1440-1472`.

`GP_TCP_RELAYS` accepts non-public relay addresses when
`local_discovery_enabled` is false. This allows outbound TCP connections to
internal hosts. In our tests, it accepted `127.0.0.1`, `10.0.0.99`,
`172.16.0.1`, `192.168.1.1`, `169.254.169.254`, `0.0.0.1`, and `fd00::1`.

Fix: filter peer-supplied relay IPs when `local_discovery_enabled` is false,
while still allowing explicit local `tox_add_tcp_relay` calls. We can reuse
`ip_is_lan` (`LAN_discovery.c:96-181`) and also block the ranges it omits:
`0.0.0.0/8`, `169.254.0.0/24`, `169.254.255.0/24`, `::`, and `fc00::/7`.

### H5. Uncapped NGC `maxpeers` with eager per-peer allocation

Group founder / group peer. `group_chats.c:1818, 6889-6920`;
`os_secure_memory.c:18-26`.

The remote founder sets `maxpeers` in `shared_state` (default 100), and both
`tox_group_set_peer_limit` and `gc_state_load` accept 65,535. `peer_add` and
`GP_SYNC_RESPONSE` accept up to `maxpeers` unconfirmed peers from invented
keys. Each new entry grows `peers` with one `realloc` and linear scans.

One 41-byte `GC_Announce` in `GP_SYNC_RESPONSE` eagerly retains 160 KiB of
ring-buffer metadata, adds a 1,112-byte `GC_Peer`, and makes one 64-byte
`secure_mem` allocation before any handshake. Extrapolated to 65,535 peers,
empty ring buffers alone take 10.0 GiB plus 69.5 MiB of `GC_Peer` structs. In
production, `os_secure_memory` calls `sodium_malloc`. Its guard-paged `mmap`
and `mlock` mappings can hit OS limits much earlier.

Options: cap `maxpeers` (e.g. 1,024, as in conferences), allocate ring buffers
lazily after the handshake without per-peer `sodium_malloc`, or do both.

### H6. NGC moderator list truncation

Group peer. `group_chats.c:3068-3096`.

`validate_unpack_mod_list` hashes all `length` bytes, then unpacks only
`num_mods` entries without checking `length == num_mods * MOD_LIST_ENTRY_SIZE`.
Any peer can send a list matching `shared_state.mod_list_hash` with
`num_mods = 0` to wipe the local moderator list.

### H7. NGC plaintext password sent to unconfirmed peers

Network (knowing a member group public key).
`group_chats.c:1669-1692, 2156-2192, 2649-2720, 5425-5435`.

After a handshake, an unconfirmed peer receives the plaintext group password
without proving knowledge of it. This happens in `GP_INVITE_REQUEST` (after
`GP_HS_RESPONSE_ACK`), `GP_PEER_INFO_RESPONSE` (after `GP_PEER_INFO_REQUEST`),
and `GP_SYNC_REQUEST` (after `GP_INVITE_RESPONSE`).

Fix (wire-breaking): verify password knowledge without disclosing it (e.g. a
PAKE or verifier).

### H8. NGC empty sanctions list replay

Group peer. `group_moderation.c:431-467, 580-586`; `group_chats.c:3247-3250`.

`sanctions_list_make_hash` returns 32 zero bytes when `num_sanctions == 0` and
omits the version. Any peer can replay the founder's initial signature with
`version = UINT32_MAX` to clear the sanctions list and block later updates.
`sanctions_list_check_integrity` allows wrapping from `UINT32_MAX` to 0, but
`handle_gc_sanctions_list` drops any packet with `creds.version` below
`chat->moderation.sanctions_creds.version`. This pins the list at `UINT32_MAX`.

Fix (wire-breaking): remove the zero-hash early return and SHA-256 hash
`new_version` (using fixed endianness such as `net_pack_u32` instead of the
host-order `memcpy` at `group_moderation.c:461`). We should reject old all-zero
hashes once migrated, and allow the `UINT32_MAX` to 0 wrap in
`handle_gc_sanctions_list`. Older clients will reject the new hash. Accepting
the old hash during a transition keeps replay open.

## Medium

### M1. NGC handshake request replay resets active sessions

Network (captured earlier `GH_REQUEST`). `group_chats.c:5921-5931`.

`handle_gc_handshake_request` ignores a repeated `GH_REQUEST` only when its
session public key matches the current one. Replaying an older valid
`GH_REQUEST` with a different session key clears `handshaked` and overwrites
`shared_key`, which drops the active session.

Fix: require freshness (e.g. a monotonic counter or challenge-response) before
replacing an established session.

### M2. NGC private-group `join_type` is peer-controlled

Network (knowing a member group public key). `group_chats.c:5996-6000`.

In a private group, `GH_REQUEST` with `HJ_PUBLIC` is rejected. However, an
uninvited sender that sets `HJ_PRIVATE` is added to the peer list.

Fix: require an existing invite, known peer entry, or membership proof in
private groups.

### M3. NGC custom packets delivered from unconfirmed peers

Network (knowing a member group public key).
`group_chats.c:5198-5214, 6153-6156, 6366-6368`.

`handle_gc_custom_packet` does not check `gconn->confirmed`. In a
password-protected group, a handshaked peer that has not supplied the password
can deliver both lossy and lossless `GP_CUSTOM_PACKET` payloads to the client.

### M4. Invalid `Tox_User_Status` value accepted

Friend. `Messenger.c:2111-2129`.

`m_handle_packet_userstatus` accepts `USERSTATUS_INVALID` (3), which is outside
`Tox_User_Status` (0 to 2). Events-only clients receive 3 from
`tox_events_iterate`. Calling `tox_events_load` then returns `NULL` for the
entire serialised batch.

### M5. Reused NGC slot treats friend 0 as invited

Friend in slot 0 (knowing `chat_id`). `group_chats.c:7535-7560`.

`get_new_group_index` resets `saved_invites` to -1 only on newly allocated
slots, not reused `CS_NONE` slots zeroed on deletion. Friend 0 can accept an
invite to a new private group in that slot without being invited.

### M6. TCP relay `lock_count` leak and `sleep_count` underflow

TCP relay. `TCP_connection.c:1140-1186`.

A second routing response on a new connection ID resets an online slot to
`TCP_CONNECTIONS_STATUS_REGISTERED` without decrementing `lock_count` or
clearing the old connection ID. Killing the connection then skips the decrement
and leaves the unused relay pinned alive. If the slot is reused and marked
sleeping, a stale disconnect on the old connection ID decrements `sleep_count`
from 0 to `UINT32_MAX` (`TCP_connection.c:1174`). This keeps the relay connected
instead of sleeping.

Fix: check prior slot status and connection ID before updating either counter.

### M7. Empty group announce poisons announce responses

Network (tested via `group_announce` functions, not UDP).
`group_announce.c:170-228`; `group_onion_announce.c:47-81`.

`gca_unpack_announce` accepts entries with neither an IP/port nor a TCP relay.
Once stored, `gca_pack_announces_list` returns -1 for any response containing
that entry, so `pack_group_announces` fails instead of returning valid peers.

### M8. DHT public key squatting

Conference peer / direct API. `group.c:2472`; `net_crypto.c:2054-2116`;
`TCP_connection.c:702-706`.

Unverified DHT public keys collide in `new_tcp_connection_to`. This makes
`new_crypto_connection` fail even with UDP enabled. A conference peer can send
`PEER_RESPONSE_ID` claiming another peer's DHT key to block new connections to
that peer.

Options:

- Add proof of possession in `handle_dhtpk_announce` (`onion_client.c:1209`)
  and conference announcements. This fixes the root cause and keeps
  `TCP_Connections` 1:1 with DHT keys, but it is wire-breaking and needs a
  DH/box proof for X25519.
- Isolate collisions locally. Do not fail `new_crypto_connection` on collision,
  attach the TCP slot after the handshake (or share it), and let a verified
  peer evict an unconfirmed claimant. This is wire-compatible, but it adds
  state in `TCP_connection.c` and `net_crypto.c` and leaves brief unconfirmed
  state.

### M9. NGC `GP_PING` IP reflection and `GR_ACK_REQ` amplification

Group peer (confirmed). `group_chats.c:2546-2554, 5396-5406, 6445, 7230`.

Senders attach an IP to `GP_PING` only when `!gcc_conn_is_direct`, but
`handle_gc_ping` still overwrites `gconn->addr.ip_port` while already direct.
`handle_gc_lossy_packet` refreshes `last_received_direct_time` without
resetting `addr.ip_port` to the UDP source, and `GR_ACK_REQ` has no cooldown.
Without IP spoofing, a peer can reflect repeated resends of an unacknowledged
chunk to any third-party address. Each 87-byte `GR_ACK_REQ` payload triggered a
582-byte resend of a 500-byte `MAX_GC_PACKET_CHUNK_SIZE` chunk in the same
`tox_iterate`. That is 6.7x UDP-payload amplification (5.3x with 28-byte IPv4
and UDP headers).

Options: add a per-slot or per-peer `GR_ACK_REQ` cooldown, and either ignore
`GP_PING` IPs while direct or probe the new address before switching.

### M10. Cookie-request rate-limit starvation

Network. `net_crypto.c:212-214, 368-403`.

`udp_handle_cookie_request` spends a token from the 10-token bucket (refilled
at 1 per 100 ms) before `handle_cookie_request` checks `COOKIE_REQUEST_LENGTH`
(145 bytes). Wrong-length packets as small as 1 byte drain the bucket and drop
subsequent valid-length cookie requests.

### M11. NGC unlocked-topic observer bypass

Group peer (observer). `group_chats.c:666, 3961-3969`.

While topic lock is disabled, `gc_get_enc_pk_from_sig_pk` searches only current
`chat->peers`, and the sender role is not checked. An observer can change the
topic by signing `GP_TOPIC` with a fresh unknown key.

Options:

- Require the signer to be a current non-observer in `chat->peers`. This is
  simple and wire-compatible, but it drops valid topics from departed or
  unconnected peers.
- Reject direct `GP_TOPIC` from observers (`role > GR_USER`) and convert the
  Ed25519 signing key to Curve25519 for `sanctions_list_is_observer`. This is
  wire-compatible and keeps topics from departed peers, but a joiner connected
  only to an observer misses the topic.

### M12. NGC unlocked-topic `UINT32_MAX` version lock-out

Group peer. `group_chats.c:3846-3848, 3971-3988, 4796`.

When topic lock is disabled, `shared_state.topic_lock` holds the topic version
at unlock time. Normally only that version is accepted, or `topic_lock + 1`
from the founder updating the topic just before re-enabling the lock. During
`GC_PING_TIMEOUT` after join, any version is accepted. A peer sending
`UINT32_MAX` permanently blocks later `tox_group_set_topic` calls.

Options:

- Require `version == shared_state.topic_lock` (keeping the founder `+ 1`
  exception). This stops lock-out and is wire-compatible, but a topic arriving
  before `shared_state` waits until the next sync.
- Reject `version > shared_state.topic_lock + 1` during the join window. This
  keeps fast sync, but it allows a one-step mismatch on stale `shared_state`.

## Low

- **L1. NGC handshake mutates state before signature-key check.** Group peer.
  `group_chats.c:5783-5817, 5913-5992`. Both handshake handlers derive
  `shared_key` (and `GH_REQUEST` clears `handshaked`) before calling
  `validate_sig_pk`. If validation fails, the derived key stays in place.
- **L2. Stale trailing bytes in NGC password and nick.** Group peer.
  `group_chats.c:318, 744-759, 2673`. Shortening a password or nick leaves old
  trailing bytes in the buffer. `send_self_to_peer` copies all
  `MAX_GC_PASSWORD_SIZE` bytes into `GP_PEER_INFO_RESPONSE` and leaks the old
  password suffix.
- **L3. Disconnect sent for unregistered TCP relay slot.** TCP relay.
  `TCP_connection.c:744-750`; `TCP_client.c:519-528`. `kill_tcp_connection_to`
  calls `send_disconnect_request` while a slot is still
  `TCP_CONNECTIONS_STATUS_NONE`. This clears sub-connection 0 and sends a
  disconnect notification for it.
- **L4. TCP client dispatches data for inactive connection IDs.** TCP relay.
  `TCP_client.c:526, 893-898`; `TCP_connection.c:1208-1216`. Incoming data
  invokes `data_callback` when `connections[con_id].status == 0`. Inactive
  slots hold `number == 0`, which `tcp_conn_data_callback` maps to connection
  slot 0.
- **L5. Unbounded UDP and TCP receive loops.** Network / TCP peer.
  `network.c:318`; `TCP_client.c:952`; `TCP_server.c:1169`. All three loops
  drain until empty in one tick, so a sustained flood can stall the iteration.
- **L6. Stale `friend_connection_id` after switching NGC group to private.**
  Group founder / local. `group_chats.c:212-217`.
  `kill_group_friend_connection` leaves the old ID set. Switching public to
  private and later leaving kills an unrelated friend connection that reused
  the slot.
- **L7. Uncapped `GROUP_INVITE` name length.** Friend.
  `Messenger.c:2333-2348`. `group_name_len` is not checked against
  `MAX_GC_GROUP_NAME_SIZE` (48). No overflow occurs in `toxcore`, but clients
  assuming that cap receive oversized names.
- **L8. Conference thaw bypasses `MAX_GROUP_PEERS`.** Conference peer.
  `group.c:721`. `note_peer_active` checks `INT32_MAX` instead of
  `MAX_GROUP_PEERS` (1,024), so thawing frozen peers grows a conference past
  1,024.
- **L9. Group probe replies while leaving.** Friend.
  `group_chats.c:8884-8899`. `handle_gc_probe_packet` skips `CS_NONE` and
  `CS_DISCONNECTED`, not `CS_LEAVING`. This reveals membership to a friend
  probing with a known `chat_id`. Fix: guard with `group_can_handle_packets`.
- **L10. Stale `tcp_connection_num` on NGC peer deletion.** Group peer.
  `group_connection.c:733-735`; `group_chats.c:7321-7327`.
  `gcc_mark_for_deletion` leaves `tcp_connection_num` set, and `do_gc_tcp` runs
  before `do_peer_delete` without skipping `pending_delete`. This marks a
  reused slot `TCP_CONN_SLEEPING` and increments `sleep_count` on its online
  relays.
- **L11. Zeroed onion friend slot read after deletion.** Conference peer.
  `friend_connection.c:476`; `onion_client.c:1236-1258, 1637`. When the sole
  online conference peer is a non-friend and sends `CRYPTO_PACKET_DHTPK` with a
  new DHT key, `dht_pk_callback` deletes it via `onion_delfriend`. The slot is
  zeroed without reallocating (no use-after-free), and
  `handle_dhtpk_announce` sends a `NET_PACKET_NODES_REQUEST` for the all-zero
  key.
- **L12. No cooldown on failed NGC key-rotation requests.** Group peer.
  `group_chats.c:4102-4122`. `handle_gc_key_exchange` allocates `secure_mem`
  and generates a keypair, then returns without setting a cooldown when
  `encrypt_precompute` fails. This allows repeated CPU and `secure_mem` churn.
  Fix: use a separate cooldown timestamp, because `group_chats.c:3772` uses
  `last_key_rotation` to time out peers that stop rotating.
- **L13. NGC invite confirmation accepts own public key.** Friend.
  `group_chats.c:8686-8709, 8733-8752`. `handle_gc_invite_confirmed_packet`
  does not reject `peers[0]` before calling `connect_through_friend`. This sets
  `friend_number` on our own connection and, when present, copies the friend's
  address or adds TCP relays.
- **L14. Restored locked NGC topic skips moderator check.** Untrusted
  `GC_State`. `group_chats.c:8171-8180, 8352-8360`. `check_gc_state` and
  `restore_gc_moderation_and_topic` accept a topic signed by a non-moderator
  while topic lock is enabled. Fix: check `mod_list_verify_sig_pk` when locked.
- **L15. Unvalidated saved NGC self role and status.** Untrusted savedata.
  `group_pack.c:283-284`. `load_unpack_self_info` casts `self_role` and
  `self_status` to `Group_Role` and `Group_Peer_Status` without checking
  against `GR_OBSERVER` and `GS_BUSY`.

## Verification

We reproduced all 35 findings with 46 unit tests (kept outside the repository)
using Clang 21.1.8 on `45b8cbedc`, which differs from `13eae36b0` only in
`other/android/default.nix`. Forty-five failed on assertions under ASan, UBSan,
and LSan, with no sanitiser or leak errors. The remaining test (the
`restore_gc_sanctions_list` path in H2) passed its assertion and failed under
Valgrind 3.27.1 (`--track-origins=yes`).

The H2 packet-handler test also failed under Valgrind. Its assertion failed
under ASan and `-ftrivial-auto-var-init=zero`, and passed under non-ASan `-O0`
and `-ftrivial-auto-var-init=pattern`. The M6 `sleep_count` underflow also
triggered `-fsanitize=unsigned-integer-overflow`. Tests for the H3 global cap,
H5, and L5 assert against candidate limits (64 relays, 1,024 peers, and 1,024
packets per tick) because the code sets none.

We did not run MSan, `auto_tests/`, or fuzz tests.

## Non-security bugs

These bugs are outside the security review. We reproduced them with 10
additional unit tests on `45b8cbedc` (8 under ASan, UBSan, and LSan; B3 and B4
as noted).

- **B1. `GR_ACK_REQ` resends empty slot 0.** `group_chats.c:5396-5406`.
  `message_id == 0` matches an empty zero-initialised `send_array[0]` entry and
  triggers a resend. Fix: check `time_added != 0`.
- **B2. Conference AV relay echoes to slot 0.** `group.c:2640-2665`.
  `comp_val_old[1]` starts at `UINT64_MAX`, so `to_send[1]` stays 0 and echoes
  relayed lossy AV packets back to an excluded slot-0 sender. Fix: initialise
  `to_send` from `connected_closest[0]` and `comp_val_old[1]` to 0.
- **B3. Self-`memcpy` in `gc_set_topic`.** `group_chats.c:3859, 3938`.
  Re-enabling topic lock with an existing topic calls `memcpy` with identical
  source and destination pointers (C11 `restrict` UB). Clang 21 ASan and
  Valgrind 3.27.1 ignore exact `dst == src`. We reproduced it with a
  `-Wl,--wrap=__asan_memcpy` wrapper that aborts on `dst == src`.
- **B4. `dht_addfriend` wraps `num_friends`.** `DHT.c:1666-1687`. Adding a
  65,536th distinct friend wraps the `uint16_t` count from 65,535 to 0. We
  reproduced it without ASan at `-O3 -march=native -flto` using a doubling
  allocator.
- **B5. `friend_connection` wraps `lock_count`.**
  `friend_connection.c:677-687, 807`. `friend_connection_lock` and
  `new_friend_connection` wrap past `UINT16_MAX` on extra direct calls; normal
  `toxcore` callers (1 friend plus at most 65,535 conferences) stop at 65,535.
- **B6. `break_files` leaves `num_sending_files` non-zero.**
  `Messenger.c:1746-1772`. Disconnecting during an active send leaves the
  `uint32_t` counter non-zero. While that friend is online, `toxcore` wastes up
  to 128 passes per tick scanning empty file-sending slots.
- **B7. Deleted conference matches all-zero ID.** `group.c:417`.
  `conference_by_id` does not skip `GROUPCHAT_STATUS_NONE` slots.
- **B8. Reused conference slot drops offline peers.** `group.c:292-296`.
  `create_group_chat` skips `setup_conference` on reused slots zeroed by
  `wipe_group_c`, which leaves `maxfrozen` at 0.
- **B9. Conference title length truncates modulo 256.** `group.c:2564, 2967`.
  `settitle` takes `uint8_t`, so `PEER_TITLE_ID` and `GROUP_MESSAGE_TITLE_ID`
  payloads over 255 bytes are truncated (e.g. 260 bytes becomes 4) instead of
  rejected, with no overflow. Fix: widen the parameter to `uint16_t`.
- **B10. Bind loop wraps when `port_to` is 65,535.** `network.c:508`. The
  `uint16_t tries <= port_to` loop wraps past 65,535 to ports 0 and 1, and
  cannot terminate if every bind fails.
