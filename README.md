# beeswax

Usernames and passwords that bots tried against my honeypots.

Everything here was captured from real login attempts against decoy systems I run on the public internet. None of it was guessed, generated or copied from another list. If something is in these files, a bot actually sent it.

## Files

| File | Contents | Entries |
|---|---|---|
| `honeypot_usernames.txt` | Every distinct username bots tried | 4,461 |
| `honeypot_passwords.txt` | Every distinct password bots tried | 56,916 |

- One entry per line, UTF-8.
- No duplicates.
- **Sorted by how often bots tried it, most-tried first.** The top of each file is the best short list. The long tail is where the unusual entries are.
- Usernames and passwords are listed separately, not as pairs.

## What's in it

The lists cover about **274,600 login attempts from November 19 to December 14, 2026**, from three kinds of decoy:

| Source | Attempts | What it adds |
|---|---|---|
| SSH and Telnet honeypots (Cowrie) | ~273,500 | Most of both lists: botnets, cloud-credential stealers and crypto miners |
| Fake AI chat interfaces (Open WebUI) | 1,080 | Email-style usernames and the passwords bots use against self-hosted AI tools |
| Fake industrial control screen (VNC) | 73 | Passwords only, since VNC has no username |

### Most tried

| Rank | Username | Password |
|---|---|---|
| 1 | `root` | `123456` |
| 2 | `admin` | `123` |
| 3 | `ubuntu` | `1234` |
| 4 | `user` | `12345678` |
| 5 | `deploy` | `root` |
| 6 | `debian` | `password` |
| 7 | `test` | `12345` |
| 8 | `ftpuser` | `1` |
| 9 | `user1` | `admin` |
| 10 | `claude` | `P@ssw0rd` |

`claude` in the top ten is new this year: bots now look for servers set up to run AI coding agents.

## What's not in it

- **My own test traffic and internal addresses.** Removed before export.
- **Blank passwords.** 181 attempts with no password aren't included as a line.
- **Accounts bots created for themselves.** When a bot registers a new account on a decoy, it picks a random password. That's not a guess, so it's left out.
- **API keys.** Rejected access keys sent to fake AI endpoints are keys, not passwords.
- **VNC passwords the honeypot couldn't identify.** VNC never sends the password itself. The honeypot can only recognise a password that's on its own list, so many VNC guesses are missing.
- **Source IPs and timestamps.** These lists are for testing passwords, not for tracking attackers.

## How to use it

- **Audit your own systems.** If a password on your servers, devices or admin panels is anywhere in `passwords.txt`, bots are already trying it. Change it.
- **Block lists.** Reject these passwords when users set or change them.
- **Authorized testing.** Use them for spraying and brute-force tests against systems you own or have written permission to test.
- **Research.** Compare them with other wordlists to see what bots are targeting now.

Only use these lists on systems you own or have written permission to test.

## Notes

- Entries are recorded exactly as received. Some contain spaces, symbols, non-English characters or whole commands that bots pasted into the password field.
- A carriage return or newline inside an entry is written as `\r` or `\n`, so each attempt stays on one line.
- A handful of entries may look like real credentials. Each one was sent *to* my honeypot by a bot. None came from a real system.

## Updates

I update the lists as the honeypots keep collecting. Each refresh re-sorts the full history, so an entry's position can change between versions.

## License

Released for defensive security, research and authorized testing. Use at your own risk.
