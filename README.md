# 🔐 Gatekeeper: one sign-in for a family of products

> A standalone authentication service that four products signed in through (tell.guru, PullMyBeer, Pin & Grin and the castle), while they still had accounts. It has since been retired along with the accounts. The engineering is what's worth showing.

> ℹ️ **Portfolio showcase.** This repository presents the architecture and selected engineering of the service. It is **source-available, not open-source**: see [LICENSE](./LICENSE). The snippets are trimmed from the real code; the full code, tests and infrastructure are private.

---

## What it was

Each product had its own backend, and none of them wanted to own passwords, email addresses or sessions. So one small Spring Boot service did it for all of them: it sent the sign-in letter, kept the accounts and issued the tokens. The products never shared a secret with it. They fetched its public key and checked signatures on their own.

- **Passwordless sign-in:** one magic link, one letter for every product.
- **Anonymous visitors** got a token too, so a product could count and rate-limit them without asking for an address.
- **Sessions:** 15-minute access tokens, 30-day refresh tokens rotated on every use, and a hard 90-day ceiling.
- **Product backends** could ask for a subject's address over a separate internal port, and nobody else could.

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

![Java](https://img.shields.io/badge/Java-21-437291?logo=openjdk&logoColor=white)
![Spring Boot](https://img.shields.io/badge/Spring_Boot-3.3-6DB33F?logo=springboot&logoColor=white)
![Spring Data JPA](https://img.shields.io/badge/Spring_Data-JPA-6DB33F?logo=spring&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-Flyway-336791?logo=postgresql&logoColor=white)
![JJWT](https://img.shields.io/badge/JJWT-RS256_·_JWKS-000000?logo=jsonwebtokens&logoColor=white)
![Bucket4j](https://img.shields.io/badge/Bucket4j-rate_limiting-orange)
![Testcontainers](https://img.shields.io/badge/Testcontainers-PostgreSQL-2496ed?logo=docker&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Traefik-2496ed?logo=docker&logoColor=white)

---

## Engineering highlights

### 🔁 Refresh-token rotation that tells a second tab from a thief

Every refresh rotates the token: the old one's hash goes into a denylist and a new pair is issued. The trouble is that perfectly innocent clients replay a just-rotated token all the time: two tabs waking up together, a double reload, a retry after a timeout. So a token presented again **within 60 seconds** of its rotation is forgiven. One presented again **after** that is treated as stolen, and the **whole session** is revoked, not just the token. Refusing only the token presented would leave the thief, who rotated first and now holds a different one, signed in.

```java
@Transactional(noRollbackFor = UnauthorizedException.class)
public TokenPair refreshTokens(String refreshToken, String clientIp) {
  Claims claims = parseRefreshToken(refreshToken);
  String tokenHash = sha256Hasher.hash(refreshToken);
  // ...
  RevokedRefreshToken revoked = revokedRefreshTokenRepository.findById(tokenHash).orElse(null);
  if (revoked != null) {
    if (revoked.getCreatedAt().isBefore(Instant.now().minus(ROTATION_GRACE))) {
      revokeSession(sessionId, subjectId);   // a stolen token ends the whole chain
      throw new UnauthorizedException("Refresh token was revoked");
    }
    // rotation race: the same token seconds later — a second tab, not a thief
  } else {
    // the token hash is the primary key: of two simultaneous requests, the loser
    // inserts nothing, so the race is settled by the database, not by a caught exception
    revokedRefreshTokenRepository.revoke(tokenHash, subjectId, expiry, Instant.now());
  }
  return issueTokens(subjectId, kind, sessionId, sessionStartedAt);
}
```

Two details that took longer than the rest:

- **`noRollbackFor`.** The revocation is written and then an exception is thrown. With Spring's default rollback rule, the throw would take the revocation row with it: the victim gets a 401, and the thief's token goes on refreshing.
- **No caught unique-violation.** A duplicate-key exception leaves the transaction rollback-only, so the very race the grace window forgives would still surface as a 500 at commit. The insert declines the duplicate instead, and the call returns zero rows.

Rotation renews the expiry every time, so a session that's used regularly never reaches its 30 days. Without an **absolute 90-day ceiling**, a stolen token kept quietly alive would be immortal.

### ✉️ A magic link that's single-use, browser-bound and doesn't enumerate

The link's token is stored only as a SHA-256 hash and lives 15 minutes. It's spent in **one conditional update** before anything is read back. "Check it's unused, then mark it used" as two steps lets two simultaneous requests both pass, and here simultaneous requests are the normal case: mail clients prefetch links and people double-tap.

The link is also **bound to the browser that asked for it** through a challenge cookie. The cookie is checked *before* the link is spent, so a click in the wrong browser doesn't burn a link its owner hasn't used yet.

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

A link that never existed, one already spent and one expired all get **the same message**. Telling them apart would tell whoever is guessing which of their guesses was once real. Requesting a link answers identically whether or not the address has an account.

### 🔑 RS256 + JWKS, so products verify without a shared secret

Tokens are signed with an RSA private key that never leaves the service. Product backends fetch the public key from `/.well-known/jwks.json` and verify locally. Verifying with an RSA key also pins the algorithm family, which closes the classic **RS256 → HS256 downgrade** (a token signed with HMAC, using the public key bytes as the "secret").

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

### 🗝️ Email addresses encrypted, with a separate key for lookups

Addresses are stored with **AES-GCM** (a random 12-byte IV per value). Looking an address up uses an **HMAC-SHA256** of it under a different key. The two keys are independent on purpose: the encryption key can be rotated without invalidating every lookup hash, and a leak of one doesn't compromise the other. Logs only ever see a masked address.

### 🚪 Two ports, and neither admits the other exists

The internal API, which lets a product backend ask for a subject's address, listens on a separate port that's only reachable on the Docker network. A filter keeps the two apart **in both directions**: `/internal` only on the internal port, and nothing *but* `/internal` there, with a 404 either way so the public side doesn't learn the path exists.

The path is checked the way Spring will route it, decoded and with `;parameters` stripped, rather than as the raw URI: `/internal;x=1/users/…` doesn't *start with* `/internal/` as a string, but it reaches the same controller.

### Other things worth a mention

- **Rate limits that need two things changed at once.** Magic-link requests are limited per email *and* per IP, anonymous-token minting per device id *and* per IP (IPv6 collapsed to `/64`), all with Bucket4j. Getting a fresh bucket takes a new address *and* a new IP at the same time.
- **The real client IP** is read from a trusted hop count in `X-Forwarded-For`, never the spoofable leftmost entry.
- **Kinds survive rotation.** Refreshing never quietly promotes an anonymous visitor to a registered one, or the reverse.
- **`Cache-Control: no-store`** on every response that carries a token.
- **A nightly cleanup job** removes expired links and denylist rows, so the tables don't grow forever.
- **Tests against a real PostgreSQL** via Testcontainers, including the refresh-and-verify races above, so the transaction behaviour is tested on the database it actually runs on.

---

## Why it was retired

The products it served stopped needing accounts. A tarot reading doesn't need to know who asked, a beer prophecy doesn't need to know who's thirsty, and a voodoo doll is happy living in your browser. So the products dropped sign-in, and the service had nothing left to guard. It ran in production until then; this repository is what's left of it.

---

## Related

- 🔮 [tell.guru](https://tell.guru) · [showcase](https://github.com/MnimiMi/tellguru-showcase)
- 🍺 [PullMyBeer](https://beer.tell.guru) · [showcase](https://github.com/MnimiMi/pullmybeer-showcase)
- 📌 [Pin & Grin](https://pin-grin.tell.guru) · [showcase](https://github.com/MnimiMi/pin-and-grin-showcase)
- 🏰 [The Castle](https://castle.tell.guru)
