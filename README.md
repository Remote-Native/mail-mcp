# mail-mcp

A multi-user MCP server for standard IMAP/SMTP mailboxes. **Status: in development, nothing usable yet.**

Planned:

- Own IMAP/SMTP engine: folders, search, read, drafts, move and flag. Sending only after explicit per-mailbox approval.
- Gateway with OAuth sign-in, so each user adds their own mailboxes on a web page and connects the server to their own Claude account.
- Credentials encrypted at rest, one isolated engine process per user, SSRF guard for user-supplied hosts, audit log.

## License

MIT, see [LICENSE](LICENSE).
