# 🔐 Gatekeeper: one sign-in for a family of products

> A standalone identity and authentication service. Four products signed in through it while they still had accounts: tell.guru, PullMyBeer, Pin & Grin and the castle. It's retired now, along with the accounts. The engineering is what's worth showing.

> ℹ️ **Portfolio showcase.** This repository shows the architecture and some of the engineering of the service. It is **source-available, not open-source**: see [LICENSE](./LICENSE). The snippets are trimmed from the real code. The full code, tests and infrastructure are private.

---

## What it was

Each product had its own backend, and none of them wanted to own passwords, email addresses or sessions. So one small Spring Boot service did it for all of them. It sent the sign-in letter, kept the accounts and issued the tokens.

The products never shared a secret with it. They fetched its public key and checked the signatures themselves.

- **Passwordless sign-in:** one magic link, one letter for every product.
- **Anonymous visitors** got a token too. A product could count them and rate-limit them without asking for an address.
- **Sessions:** 15-minute access tokens, 30-day refresh tokens rotated on every use, and a hard 90-day ceiling.
- **Product backends** could ask for a user's address over a separate internal port. Nobody else could.

**Its life, in short:** designed as a shared service, plugged into four products, run in production, and retired when the last product dropped accounts.

---

## Architecture

```mermaid
graph TD
    A[Browser] -->|"/api/auth/*<br/>magic link · verify · refresh · logout"| G["Gatekeeper<br/>Spring Boot · public port"]
    G -->|"/.well-known/jwks.json"| P["Product backends<br/>tell.guru · PullMyBeer · Pin & Grin · castle"]
    P -->|"verify RS256 locally<br/>(no shared secret)"| P
    P -->|"internal port · /internal/users/{id}/email"| GI["Gatekeeper<br/>internal port"]
    G --> DB[("PostgreSQL<br/>Flyway")]
    GI --> DB
    G --> R["Resend<br/>sign-in letters"]

    style G fill:#378ADD,color:#fff
    style GI fill:#555,color:#fff
    style P fill:#1D9E75,color:#fff
    style DB fill:#336791,color:#fff
    style R fill:#D4537E,color:#fff
```

---

## Tech stack

| Area | Technologies |
|---|---|
| Language | Java 21 |
| Framework | Spring Boot 3.3 (Spring MVC, plain servlet filters, no Spring Security) |
| Persistence | PostgreSQL, Spring Data JPA |
| Migrations | Flyway |
| Tokens | JJWT: RS256, JWKS |
| Crypto | AES-GCM, HMAC-SHA256, SHA-256 |
| Rate limiting | Bucket4j, Caffeine |
| Testing | JUnit 5, Testcontainers (PostgreSQL) |
| Infrastructure | Docker, Traefik |

---

## Threat model at a glance

| Threat | What stands in the way |
|---|---|
| A stolen refresh token | Rotation, replay detection after the grace window, the whole session revoked |
| A magic link used twice | Spent in one conditional update |
| A magic link opened by someone else | Bound to the requesting browser by a cookie |
| Guessing which addresses have accounts | The same answer and the same letter either way |
| A forged token | RS256, the algorithm pinned by the key type |
| A refresh token used as an access token | A different audience and a `type` claim |
| A database leak | Addresses encrypted with AES-GCM |
| Lookups giving the addresses away | A separate HMAC key just for lookups |
| Request floods | Rate limits on two keys at once |
| The internal API reached from outside | Its own port, not published, and a filter on both ports |

---

## Engineering highlights

### 🔁 Refresh-token rotation with a grace window

Every refresh rotates the token. The old token's hash goes into a denylist, and a new pair is issued.

The trouble is that innocent clients replay a just-rotated token all the time. Two tabs wake up together. Someone reloads twice. A request is retried after a timeout. So a token presented again **within 60 seconds** of its rotation is accepted. One presented again **after** that is treated as stolen, and the **whole session** is revoked, not just that token. Refusing only the token presented would leave the thief signed in, because the thief rotated first and holds a different one.

**This is a trade-off, not magic.** Inside the 60 seconds, the service can't tell a second tab from an attacker with the same token. Both get a new pair, so for a moment one session can have two branches. The window buys working tabs. The price is that a replay is only caught once the window is over.

```java
@Transactional(noRollbackFor = UnauthorizedException.class)
public TokenPair refreshTokens(String refreshToken, String clientIp) {
  Claims claims = parseRefreshToken(refreshToken);
  String tokenHash = sha256Hasher.hash(refreshToken);
  // ...
  RevokedRefreshToken revoked = revokedRefreshTokenRepository.findById(tokenHash).orElse(null);
  if (revoked != null) {
    if (revoked.getCreatedAt().isBefore(Instant.now().minus(ROTATION_GRACE))) {
      revokeSession(sessionId, subjectId);   // a late replay ends the whole chain
      throw new UnauthorizedException("Refresh token was revoked");
    }
    // inside the grace window: accepted, nothing new to revoke
  } else {
    // the token hash is the primary key: of two simultaneous requests, the loser
    // inserts nothing, so the race is settled by the database, not by a caught exception
    revokedRefreshTokenRepository.revoke(tokenHash, subjectId, expiry, Instant.now());
  }
  return issueTokens(subjectId, kind, sessionId, sessionStartedAt);
}
```

Two details took longer than everything else:

- **`noRollbackFor`.** The revocation is written, and then an exception is thrown. With Spring's default rollback rule, the exception would take the revocation row with it. The victim would get a 401, and the thief's token would go on refreshing.
- **No caught unique-violation.** A duplicate-key exception marks the transaction rollback-only. So the very race the grace window allows would still come back as a 500 at commit. Instead, the insert quietly declines the duplicate, and the call returns zero rows.

Rotation renews the expiry every time, so a session that's used regularly never reaches its 30 days. Without an **absolute 90-day ceiling**, a stolen token kept quietly alive would live forever.

### ✉️ A magic link that's single-use, browser-bound and doesn't enumerate

The link's token is stored only as a SHA-256 hash, and it lives 15 minutes. It's spent in **one conditional update**, before anything is read back. "Check it's unused, then mark it used" in two steps would let two requests at the same moment both pass. And here that's the normal case: mail clients prefetch links, and people double-tap.

The link is also **bound to the browser that asked for it**, through a challenge cookie. The cookie is checked *before* the link is spent. So a click in the wrong browser doesn't burn a link its owner hasn't used yet.

```java
@Transactional
public User verify(String rawToken, String challenge) {
  String tokenHash = sha256Hasher.hash(rawToken);
  MagicLinkToken token = magicLinkTokenRepository.findByTokenHash(tokenHash)
      .orElseThrow(() -> new UnauthorizedException("Invalid or expired login link"));

  if (token.getChallengeHash() != null
      && !token.getChallengeHash().equals(challenge == null ? null : sha256Hasher.hash(challenge))) {
    throw new UnauthorizedException(
        "Open this link in the browser you asked for it from", WRONG_BROWSER_CODE);
  }

  if (magicLinkTokenRepository.consume(tokenHash, Instant.now()) == 0) {   // one statement
    throw new UnauthorizedException("Invalid or expired login link");
  }
  // ... read back only the link this call actually consumed
}
```

The cookie protects against a link opened in another browser. It doesn't protect a mailbox or a browser that's already compromised, and it isn't a second factor.

A link that never existed, one already spent and one expired all get **the same message**. Telling them apart would tell a guesser which guesses were once real.

Asking for a link doesn't enumerate either. A link is sent to any address, and the account is only created when the link is opened. So the answer, the status and the letter are the same whether or not the address has an account.

### 🔑 RS256 + JWKS, so products verify without a shared secret

Tokens are signed with an RSA private key that never leaves the service. Product backends fetch the public key from `/.well-known/jwks.json` and verify locally. Each key is published with a `kid`, its own thumbprint, so the same key always has the same name.

Verifying with an RSA key also pins the algorithm family. That closes the classic **RS256 → HS256 downgrade**, where a token is signed with HMAC using the public key's bytes as the "secret".

```java
public Claims parse(String token) {
  return Jwts.parser()
      .verifyWith(verificationKey)   // an RSA public key: HS256 tokens are refused, not "verified"
      .requireIssuer(ISSUER)
      .build()
      .parseSignedClaims(token)
      .getPayload();
}
```

**Audiences, on purpose.** All access tokens share one audience for the whole family. A registered user had the same rights in every product, so an audience per product would have restricted nothing. It would only have forced multi-audience tokens or one token per product. Refresh tokens are different. They carry the service itself as their audience and a `type` claim of `refresh`. So a 30-day refresh token is refused by every product, without each product having to remember to check.

### 🗝️ Email addresses encrypted, with a separate key for lookups

Addresses are trimmed and lower-cased first, so the same address typed differently is still the same address. Then they're stored with **AES-GCM**, with a random 12-byte IV for every value. Looking an address up uses an **HMAC-SHA256** of it, under a different key.

The two keys are separate on purpose. A leak of one doesn't give away the other. Logs only ever see a masked address.

### 🚪 Two ports, and neither admits the other exists

The internal API lets a product backend ask for a user's address. It listens on a separate port. That port isn't published by Docker and has no Traefik route, so only containers on the same Docker network can reach it.

A filter also keeps the two ports apart **in both directions**. `/internal` exists only on the internal port, and nothing *but* `/internal` exists there. The answer is a 404 either way, so the public side doesn't learn the path exists.

The filter checks the path the way Spring will route it: decoded, and with `;parameters` stripped. Not the raw URI. `/internal;x=1/users/…` doesn't *start with* `/internal/` as a string, but it reaches the same controller. There's a test for exactly that. It's one known trick covered, not every kind of path confusion, which is why the port isn't reachable from outside in the first place.

### Other things worth a mention

- **Rate limits on two keys at once.** Magic-link requests are limited per email *and* per IP. Anonymous tokens are limited per device id *and* per IP, with IPv6 grouped by `/64`. A fresh bucket needs a new address *and* a new IP at the same time. The buckets live in memory (Bucket4j and Caffeine). That's fine for a single instance, but several instances would each count on their own.
- **The real client IP** is read from a trusted hop count in `X-Forwarded-For`, never from the leftmost entry, which the client controls.
- **The kind survives rotation.** Refreshing never quietly turns an anonymous visitor into a registered one, or the other way round.
- **`Cache-Control: no-store`** on every response that carries a token.
- **A nightly cleanup job** removes expired links and old denylist rows, so the tables don't grow forever.

---

## Tests

The tests run with JUnit 5. The concurrency and transaction tests use a **real PostgreSQL through Testcontainers**, not a mock repository, so the races are tested on the database the service actually ran on. Some of what's covered:

- **Concurrency:** two tabs refreshing the same token together both get an answer; one address verified twice at the same moment ends up as one account.
- **Rotation and replay:** a new token on every rotation; a reused token accepted inside the grace window and refused after it; a late replay revokes the whole session, and the revocation outlives every token of that session.
- **Sessions:** the absolute ceiling; logout revokes the session; an access token can't be traded for a refresh token.
- **Magic links:** no account is created just by asking; the wrong browser is refused and the link stays unspent.
- **Tokens:** a foreign signature or an edited payload is refused; access and refresh tokens carry different audiences; the published key rebuilds into the original.
- **The two ports:** the internal API isn't there on the public port, not even through path parameters; the internal port serves nothing else; unknown or missing keys are refused.

---

## Why it was retired

The products it served stopped needing accounts. A tarot reading doesn't need to know who asked, a beer prophecy doesn't need to know who's thirsty, and a voodoo doll is happy living in your browser. So the products dropped sign-in, and the service had nothing left to guard. It ran in production until then. This repository is what's left of it.

---

## Related

- 🔮 [tell.guru](https://tell.guru) · [showcase](https://github.com/MnimiMi/tellguru-showcase)
- 🍺 [PullMyBeer](https://beer.tell.guru) · [showcase](https://github.com/MnimiMi/pullmybeer-showcase)
- 📌 [Pin & Grin](https://pin-grin.tell.guru) · [showcase](https://github.com/MnimiMi/pin-and-grin-showcase)
- 🏰 [The Castle](https://castle.tell.guru)
