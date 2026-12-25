# Afterburner roadmap

Built by a gap-analysis pass over the real codebase on 2026-12-23.
Effort: S = small, M = medium, L = large.

## Already built (as of this date)

- Accounts: signup/login/logout, 18+ date-of-birth gate (DOB not stored), sessions (30 days)
- Chat: DMs with one-time approval, groups (admin + member removal), blocking, chat requests
- Messages: send/receive real-time, typing indicator, presence, delivered/seen ticks,
  delete for me / for everyone (tombstone + 1-day limit), clear chat
- Voice messages (record, cancel, player with waveform/speed), emoji picker (355),
  GIF picker (GIPHY through the worker)
- End-to-end encryption: DMs ECDH P-256 + AES-GCM, groups PBKDF2 of the group code
- Look: 6 color themes, light/dark mode, wallpapers, bubble shape, font size
- Desktop 3-pane shell with icon rail, pinned chats, copy message
- Persistent storage in Durable Objects, reconnect logic, mobile layout

## Roadmap (in order)

### Phase 1 - Message model v2 (L)
Replies, reactions, edit, disappearing messages, multi-select, forwarding,
starring, pinning messages. One shared message-record change and one
mutation protocol. Disappearing messages must come before search/export.

### Phase 2 - Account security and privacy controls (M)
Two-step verification, device management, read-receipt controls,
last-seen/online visibility, about/status visibility, account deletion.
Introduces server-side settings for the first time.

### Phase 3 - History, search and export (M)
In-conversation search, export conversation, mark unread, unread filter.
Needs a paged history request first (replay is capped at 300 messages).
Search runs client-side - the server only holds ciphertext.

### Phase 4 - Conversation list, notifications and contacts (M)
Mute, archive, per-chat notification settings, notifications settings,
chat folders, contact management. Web notifications are foreground-only
until a service worker exists.

### Phase 5 - Groups 2.0 (L)
Promote/demote admins, invite links, group announcements, permissions,
pending join approvals, @ mentions. One group-model migration.

### Phase 6 - Media and files (L)
Audio and document sharing, drag-and-drop, clipboard paste, upload/download
progress, shared media gallery, profile picture. Needs chunking or an HTTP
upload path (WS frames are size-capped).

### Phase 7 - Presentation and storage polish (S)
System theme, interface scaling, storage settings. Client-only.

## Notes

- Never ship fake buttons or fake read receipts.
- Search of message text must be client-side (E2E).
- The full wishlist is roughly a WhatsApp clone (~80 features); go phase by phase.
