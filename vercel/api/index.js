"use strict";

/**
 * Proton VPN API proxy - standalone single-file build.
 *
 * Source: https://github.com/SMH01-MOD-NEXT/ProtonVPN-Next-WEB (proxy/ directory)
 * License: GPLv3 (see LICENSE in this repository)
 *
 * Changes vs upstream:
 * - core.js + quota.js + identity.js + limits.js inlined into this one file;
 *   all other imports removed (no routing.js, no store.js).
 * - /warp/reg removed (see the stub in handleProxyRequest): warp.js depends
 *   on ../src/lib/warp-masque.js, which is outside the proxy's import
 *   closure, and apiserver guest login never calls it.
 * - PROXY_BUILD renamed so /__proxy/health identifies this build.
 * - No quota store is wired in (standalone behaviour, same as upstream
 *   deno/main.ts): the quota gate is a no-op, but a signed quota cookie is
 *   still issued on every response.
 *
 * The three files in this repository (deno.ts, vercel/api/index.js and
 * worker.js) share this core verbatim. Change it in one place and copy it
 * to the other two.
 * The Node req/res adapter is appended below the core.
 */

/**
 * Who the proxy is counting.
 *
 * Two identities are tracked for every call and both are derived on the server:
 *
 *  - a cookie the proxy issues and signs. The page never sets it, cannot read
 *    it (`HttpOnly`) and cannot forge one: an edited value fails the signature
 *    check and is treated as no cookie at all.
 *  - the caller's IP address, hashed with the same secret so the store never
 *    holds a raw address.
 *
 * Clearing cookies therefore does not reset a quota, and neither does a private
 * window: the IP-scoped counter survives both. Sharing an IP with a whole
 * office is the cost of that, which is why the quotas are per-endpoint and
 * generous enough for real use, and why exceeding one replays a cached answer
 * instead of failing.
 */

const COOKIE_NAME = "pvpn_quota"
const COOKIE_MAX_AGE_SECONDS = 30 * 24 * 60 * 60

/** Scope names used in storage keys and in the diagnostics header. */
const SCOPE_COOKIE = "cookie"
const SCOPE_IP = "ip"

const encoder = new TextEncoder()

function toBase64Url(bytes) {
	let binary = ""
	for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte)
	return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

async function hmac(secret, message) {
	const key = await crypto.subtle.importKey(
		"raw",
		encoder.encode(secret),
		{ name: "HMAC", hash: "SHA-256" },
		false,
		["sign"],
	)
	return toBase64Url(await crypto.subtle.sign("HMAC", key, encoder.encode(message)))
}

/** Constant-time comparison, so a signature cannot be guessed byte by byte. */
function equals(first, second) {
	if (first.length !== second.length) return false
	let difference = 0
	for (let index = 0; index < first.length; index += 1) {
		difference |= first.charCodeAt(index) ^ second.charCodeAt(index)
	}
	return difference === 0
}

function parseCookies(header) {
	const jar = new Map()
	for (const part of String(header ?? "").split(";")) {
		const separator = part.indexOf("=")
		if (separator < 1) continue
		jar.set(part.slice(0, separator).trim(), part.slice(separator + 1).trim())
	}
	return jar
}

/**
 * Reads the signed cookie.
 *
 * @returns the identifier it carries, or null when it is missing, malformed or
 *   signed with anything other than this deployment's secret.
 */
async function readSignedCookie(header, secret) {
	const raw = parseCookies(header).get(COOKIE_NAME)
	if (!raw) return null

	const separator = raw.lastIndexOf(".")
	if (separator < 1) return null

	const id = raw.slice(0, separator)
	const signature = raw.slice(separator + 1)
	if (!/^[A-Za-z0-9_-]{16,64}$/.test(id)) return null

	return equals(await hmac(secret, id), signature) ? id : null
}

/** A fresh random identifier, signed so the browser cannot alter it. */
async function issueCookie(secret) {
	const bytes = new Uint8Array(16)
	crypto.getRandomValues(bytes)
	const id = toBase64Url(bytes)

	return {
		id,
		header: [
			`${COOKIE_NAME}=${id}.${await hmac(secret, id)}`,
			"Path=/",
			`Max-Age=${COOKIE_MAX_AGE_SECONDS}`,
			// HttpOnly is the point: the generator has no reason to read this, and
			// script access is exactly how a client-side workaround would start.
			"HttpOnly",
			"Secure",
			"SameSite=Lax",
		].join("; "),
	}
}

/**
 * The visitor address a trusted sibling deployment relays for this call.
 *
 * The Vercel function sends its fallbacks here server-side, so without this
 * header every relayed visitor would share the function's one address — a
 * single IP-scoped bucket whose replayed answers would leak across visitors.
 * The header is `<address>.<signature>`, HMAC-SHA256 keyed by a secret the
 * deployments share. An unsigned or badly signed claim is ignored rather than
 * trusted, because accepting one would let any caller pick their own quota
 * identity; with no shared secret configured the header is ignored entirely.
 */
async function readRelayAddress(header, secret) {
	if (!header || !secret) return null

	const separator = header.lastIndexOf(".")
	if (separator < 1) return null

	const address = header.slice(0, separator)
	const signature = header.slice(separator + 1)
	if (!address || address.length > 64) return null

	return equals(await hmac(secret, address), signature) ? address : null
}

/**
 * The producing half of `readRelayAddress`: the proof a relaying deployment
 * sends as `<address>.<proof>` in `x-pvpn-relay`. It lives here so both halves
 * of the scheme share one HMAC recipe.
 */
async function relayProof(address, secret) {
	return hmac(secret, address)
}

/**
 * One spelling per address.
 *
 * Hosts disagree about how to write the same caller. Deno hands over the
 * connection address, and on a dual-stack listener an IPv4 caller arrives in
 * the mapped form `::ffff:1.2.3.4`, while Cloudflare reports a plain
 * `1.2.3.4`. Some hosts also bracket an IPv6 literal or append the source
 * port. All of those are the same visitor and must reduce to one string.
 */
function normaliseAddress(value) {
	let address = String(value ?? "").trim()
	if (!address) return ""

	// `[2001:db8::1]:443` -> `2001:db8::1`
	const bracketed = address.match(/^\[(.+)\](?::\d+)?$/)
	if (bracketed) address = bracketed[1]

	// `1.2.3.4:443` -> `1.2.3.4`. Matched on the dotted quad alone, so a bare
	// IPv6, which is nothing but colons, is never read as a host:port pair.
	const withPort = address.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/)
	if (withPort) address = withPort[1]

	// `::ffff:1.2.3.4` -> `1.2.3.4`
	const mapped = address.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i)
	if (mapped) address = mapped[1]

	return address
}

/**
 * The caller's address.
 *
 * `cf-connecting-ip` is set by Cloudflare and cannot be spoofed from outside;
 * the others are checked for the Deno deployment and for local development.
 * A forwarded chain lists the client first, so only the first entry is used.
 *
 * Every source goes through `normaliseAddress`, because the quota counts a
 * hash of whatever this returns: two spellings of one caller would be two
 * buckets, so a visitor would collect a fresh allowance simply by landing on
 * a different deployment. It also stops the address echoed back to the page
 * from changing shape for no reason its reader can see.
 */
function clientAddress(request, fallback = "") {
	const direct = request.headers.get("cf-connecting-ip") ?? request.headers.get("x-real-ip")
	if (direct) return normaliseAddress(direct)

	const forwarded = request.headers.get("x-forwarded-for")
	if (forwarded) return normaliseAddress(forwarded.split(",")[0])

	return normaliseAddress(fallback)
}

/** Hashed address, so the quota store never holds a raw IP. */
async function addressIdentity(address, secret) {
	if (!address) return null
	return (await hmac(secret, `ip:${address}`)).slice(0, 32)
}

/**
 * Resolves both identities for a request, issuing a cookie when there is none
 * that verifies.
 *
 * @returns `{ scopes, setCookie }` where `scopes` is the list the quota code
 *   counts against and `setCookie` is a header value to attach, if any.
 */
async function resolveIdentity(request, { secret, relaySecret = "", address = "" } = {}) {
	const existing = await readSignedCookie(request.headers.get("cookie"), secret)
	const issued = existing ? null : await issueCookie(secret)
	const cookieId = existing ?? issued.id

	const scopes = [{ scope: SCOPE_COOKIE, identity: cookieId }]

	// A verified relay header names the real visitor; without one the address
	// of the direct connection is counted, exactly as before.
	const relayed = await readRelayAddress(request.headers.get("x-pvpn-relay"), relaySecret)
	const hashedAddress = await addressIdentity(
		relayed ? normaliseAddress(relayed) : clientAddress(request, address),
		secret,
	)
	if (hashedAddress) scopes.push({ scope: SCOPE_IP, identity: hashedAddress })

	return { scopes, setCookie: issued?.header ?? null }
}

/**
 * Quota rules for the Proton API proxy.
 *
 * The generator is a public page in front of somebody else's rate limits, so a
 * visitor holding down "refresh" burns the quota for everyone. Counting in the
 * browser cannot fix that: anything the page enforces can be edited away in the
 * dev console, and a forged response is just as easy. So the proxy counts, and
 * the page is never asked to cooperate.
 *
 * Two properties matter and both are handled here rather than at the call site:
 *
 *  - Exceeding a quota is not an error. The proxy replays the caller's own last
 *    successful response, so a spammed button shows the same data instead of a
 *    failure. Nothing another visitor fetched is ever served: replays are keyed
 *    by identity.
 *  - Quotas are consumed on success only. Proton answers a login with a captcha
 *    challenge often enough that counting attempts would lock a visitor out of
 *    a session they never received. A separate, much looser attempt ceiling
 *    keeps that from becoming a spam channel.
 *
 * Plain JavaScript rather than TypeScript on purpose: the same file is imported
 * by the Deno server, by the Cloudflare Worker and by the node test suite.
 */

const HOUR_MS = 60 * 60 * 1000

/**
 * One entry per protected endpoint.
 *
 * `/auth/v4/sessions` and `/auth/v4/credentialless` are two rules rather than
 * one: a guest login calls them in sequence, and a shared counter would block
 * the second call and replay the first call's answer in its place.
 */
const RULES = [
	{
		id: "session-open",
		limit: 1,
		windowMs: 24 * HOUR_MS,
		matches: (pathname) => pathname === "/auth/v4/sessions",
	},
	{
		id: "session-upgrade",
		limit: 1,
		windowMs: 24 * HOUR_MS,
		matches: (pathname) => pathname === "/auth/v4/credentialless",
	},
	{
		id: "logicals",
		limit: 1,
		windowMs: 2 * HOUR_MS,
		matches: (pathname) => pathname.startsWith("/vpn/v2/logicals"),
	},
	{
		id: "loads",
		limit: 3,
		windowMs: 2 * HOUR_MS,
		matches: (pathname) => pathname.startsWith("/vpn/v1/loads"),
	},
	{
		// A certificate is issued for a key, not for a server, and the page keeps
		// one for a day. A handful still has to get through: a cleared cache or an
		// expired certificate legitimately needs a new one.
		id: "certificate",
		limit: 3,
		windowMs: 24 * HOUR_MS,
		matches: (pathname) => pathname.startsWith("/vpn/v1/certificate"),
	},
]

/**
 * How many rejected calls a caller may make per window before the proxy stops
 * forwarding them at all.
 *
 * Failures do not consume the quota, so without a ceiling a script could hammer
 * a failing endpoint forever. A multiple of the quota leaves plenty of room for
 * Proton's captcha rotation, which is the only legitimate source of failures.
 */
const ATTEMPT_MULTIPLIER = 8

/** The rule guarding a path, or null when the path is not rate limited. */
function ruleFor(pathname) {
	return RULES.find((rule) => rule.matches(pathname)) ?? null
}

/**
 * A counter that has expired reads as absent, so a stale record left behind by
 * a store without precise expiry cannot keep a caller blocked.
 */
function activeRecord(record, now) {
	if (!record || typeof record !== "object") return null
	if (typeof record.resetAt !== "number" || record.resetAt <= now) return null
	return {
		used: typeof record.used === "number" ? record.used : 0,
		attempts: typeof record.attempts === "number" ? record.attempts : 0,
		resetAt: record.resetAt,
	}
}

/**
 * Decides what to do with one call, given the counters stored for it.
 *
 * @param options.rule    the matched rule
 * @param options.records counters for every scope the caller belongs to,
 *   as `{ scope, record }`; a caller is normally counted by cookie and by IP at
 *   the same time, and the strictest scope decides.
 * @returns `{ decision, resetAt, blockedScope }` where `decision` is
 *   `"forward"`, `"replay"` (quota spent, serve the caller's cached answer) or
 *   `"reject"` (attempt ceiling reached).
 */
function evaluate({ rule, records = [], now = Date.now() }) {
	let decision = "forward"
	let blockedScope = null
	let resetAt = now + rule.windowMs

	for (const { scope, record } of records) {
		const active = activeRecord(record, now)
		if (!active) continue

		if (active.attempts >= rule.limit * ATTEMPT_MULTIPLIER) {
			// Reject wins outright: this caller is not making progress anyway.
			return { decision: "reject", resetAt: active.resetAt, blockedScope: scope }
		}

		if (active.used >= rule.limit && decision === "forward") {
			decision = "replay"
			blockedScope = scope
			resetAt = active.resetAt
		}
	}

	return { decision, resetAt, blockedScope }
}

/**
 * The counter to store after a call, given the one that was there.
 *
 * @param options.success whether the upstream call succeeded; only a success
 *   spends the quota, everything else merely counts as an attempt.
 */
function nextRecord({ rule, record, now = Date.now(), success }) {
	const active = activeRecord(record, now)
	const base = active ?? { used: 0, attempts: 0, resetAt: now + rule.windowMs }

	return {
		used: base.used + (success ? 1 : 0),
		attempts: base.attempts + 1,
		resetAt: base.resetAt,
	}
}

/** Remaining quota for a caller, for the informational response header. */
function remainingFor({ rule, records = [], now = Date.now() }) {
	let remaining = rule.limit
	for (const { record } of records) {
		const active = activeRecord(record, now)
		if (!active) continue
		remaining = Math.min(remaining, Math.max(0, rule.limit - active.used))
	}
	return remaining
}

/** Storage key for a counter. */
function counterKey(ruleId, scope, identity) {
	return `count:${ruleId}:${scope}:${identity}`
}

/**
 * Storage key for a replayable response.
 *
 * Keyed by scope as well as identity: a visitor who clears cookies keeps their
 * IP, and the IP-scoped copy is what lets the proxy answer them without
 * spending a second guest session.
 */
function replayKey(ruleId, scope, identity) {
	return `replay:${ruleId}:${scope}:${identity}`
}

/**
 * Whether an upstream answer counts as a success worth storing.
 *
 * Proton reports failures inside a 200 response as often as it does with a
 * status code, so both are checked; `Code` 1000 is its "OK".
 */
function isSuccessfulPayload(status, body) {
	if (status < 200 || status >= 300) return false
	if (!body) return false
	try {
		const parsed = JSON.parse(body)
		return parsed?.Code === 1000
	} catch {
		return false
	}
}

/**
 * The quota gate the proxy runs every protected call through.
 *
 * `limits.js` holds the rules and the arithmetic, `identity.js` decides who is
 * calling and `store.js` remembers it. This file is the part that ties them
 * together and is the only one `core.js` has to know about.
 *
 * The flow for one call:
 *
 *   1. resolve the caller's cookie and IP identities, issuing a signed cookie
 *      when there is none;
 *   2. read the counters for both scopes and decide: forward, replay or reject;
 *   3. after a forwarded call, store the counter and — when it succeeded — the
 *      body, so the next call over quota has something of the caller's own to
 *      be answered with.
 *
 * Nothing here trusts the request beyond its path: no header, cookie value or
 * body can raise a limit, and the client is never told anything it could act on
 * beyond the informational `x-pvpn-quota-*` headers. The one exception is the
 * relay signature, which proves a sibling deployment vouches for the caller's
 * address rather than the caller claiming one.
 */


/** Response body handed back when a caller is over quota with nothing cached. */
function exhaustedBody(resetAt) {
	const minutes = Math.max(1, Math.ceil((resetAt - Date.now()) / 60000))
	return JSON.stringify({
		Code: 0,
		Error: `Rate limit reached. Try again in about ${minutes} minute(s).`,
		RetryAfterMinutes: minutes,
	})
}

/**
 * Prepares the gate for one request.
 *
 * @returns an object describing what to do:
 *   - `rule: null` when the path is not limited; only `setCookie` applies.
 *   - `blocked` holds a ready response body when the call must not go upstream,
 *     either a replay of the caller's own last answer or a rate-limit error.
 *   - `commit(status, body)` records the outcome of a forwarded call.
 */
async function openQuotaGate(request, pathname, { store, secret, relaySecret = "", address = "" } = {}) {
	const { scopes, setCookie } = await resolveIdentity(request, { secret, relaySecret, address })
	const rule = ruleFor(pathname)

	if (!rule || !store) {
		return { rule: null, setCookie, blocked: null, headers: {}, commit: async () => {} }
	}

	const now = Date.now()
	const records = await Promise.all(
		scopes.map(async ({ scope, identity }) => ({
			scope,
			identity,
			record: await store.get(counterKey(rule.id, scope, identity)),
		})),
	)

	const { decision, resetAt, blockedScope } = evaluate({ rule, records, now })
	const headers = {
		"x-pvpn-quota": rule.id,
		"x-pvpn-quota-limit": String(rule.limit),
		"x-pvpn-quota-remaining": String(remainingFor({ rule, records, now })),
		"x-pvpn-quota-reset": new Date(resetAt).toISOString(),
	}

	if (decision === "forward") {
		return {
			rule,
			setCookie,
			blocked: null,
			headers,
			async commit(status, body) {
				const success = isSuccessfulPayload(status, body)

				await Promise.all(
					records.flatMap(({ scope, identity, record }) => {
						const updated = nextRecord({ rule, record, now, success })
						const ttl = Math.max(1000, updated.resetAt - now)
						const writes = [store.put(counterKey(rule.id, scope, identity), updated, ttl)]

						// Only a good answer is worth replaying. Storing a captcha
						// challenge would hand it back for hours.
						if (success) {
							writes.push(store.put(replayKey(rule.id, scope, identity), { status, body }, ttl))
						}
						return writes
					}),
				)
			},
		}
	}

	if (decision === "reject") {
		return {
			rule,
			setCookie,
			headers: { ...headers, "x-pvpn-quota-state": "rejected" },
			blocked: { status: 429, body: exhaustedBody(resetAt) },
			commit: async () => {},
		}
	}

	// Over quota: answer with this caller's own last successful response. The
	// scope that ran out is tried first, then the other one, so a visitor who
	// cleared their cookies still gets the answer stored against their address
	// rather than a new guest session.
	const ordered = [
		...records.filter(({ scope }) => scope === blockedScope),
		...records.filter(({ scope }) => scope !== blockedScope),
	]

	for (const { scope, identity } of ordered) {
		const cached = await store.get(replayKey(rule.id, scope, identity))
		if (cached?.body) {
			return {
				rule,
				setCookie,
				headers: { ...headers, "x-pvpn-quota-state": "replayed" },
				blocked: { status: cached.status ?? 200, body: cached.body },
				commit: async () => {},
			}
		}
	}

	return {
		rule,
		setCookie,
		headers: { ...headers, "x-pvpn-quota-state": "exhausted" },
		blocked: { status: 429, body: exhaustedBody(resetAt) },
		commit: async () => {},
	}
}

/**
 * Proton API proxy, written against Web APIs only so the same code runs on both
 * platforms the site is deployed to.
 *
 * Deno and Cloudflare each serve the site together with their own copy of this
 * proxy, so neither deployment depends on the other being up or on the other's
 * free-plan quota. `proxy/deno/main.ts` additionally runs it standalone for the
 * Android client and the CLI, which call an absolute URL.
 */

/**
 * Bumped by hand whenever the routing or CORS behaviour changes, and reported
 * by `/__proxy/health`. Deno Deploy silently keeps serving an older build when
 * a deployment does not run, and without a marker the only symptom is a CORS
 * error that looks identical to a code bug.
 */
const PROXY_BUILD = "2026-12-04-proton-proxy-standalone"


/** Best-effort JSON store; see `store.js` for the backends behind it. */
/**
 * @typedef {object} QuotaStore
 * @property {string} id
 * @property {(key: string) => Promise<unknown>} get
 * @property {(key: string, value: unknown, ttlMs: number) => Promise<void>} put
 * @property {(key: string) => Promise<void>} delete
 */

/**
 * Per-deployment wiring for the quota gate.
 *
 * @typedef {object} ProxyContext
 * @property {QuotaStore | null} [store]
 * @property {string} [secret]
 * @property {string} [relaySecret] Shared secret verifying a relayed caller address.
 * @property {string} [address] Caller address for runtimes without an address header.
 * @property {string} [relayUrl] Sibling retried after a Proton edge error.
 */

/**
 * Fallback signing secret.
 *
 * The secret only has to be unguessable and stable for one deployment: it signs
 * the quota cookie and hashes addresses, and rotating it costs nothing worse
 * than a fresh set of counters. Setting `PVPN_QUOTA_SECRET` is still the right
 * thing to do, because a secret compiled into a public repository lets someone
 * mint their own cookie — which only ever buys them a new cookie-scoped
 * counter, since the address-scoped one applies regardless.
 */
const FALLBACK_SECRET = "pvpn-next-quota-fallback-secret"

/**
 * Origins allowed to read proxied responses.
 *
 * Patterns rather than a fixed list: the site is reachable through the apex
 * domain, subdomains, Cloudflare preview deployments and local dev servers on
 * arbitrary ports, and an origin missing from a hardcoded list fails in a way
 * that looks exactly like a broken proxy.
 */
const ALLOWED_ORIGIN_PATTERNS = [
	/^https:\/\/([a-z0-9-]+\.)*protonnext\.qzz\.io$/,
	/^https:\/\/[a-z0-9-]+\.workers\.dev$/,
	/^https:\/\/[a-z0-9-]+\.pages\.dev$/,
	// Northflank names a service `<service>--<project>--<team>.code.run`, so the
	// mirror there is matched by shape rather than by a name that changes with
	// the project it lives in.
	/^https:\/\/[a-z0-9-]+(--[a-z0-9-]+)+\.code\.run$/,
	// Choreo serves every deployment from a `choreoapps.dev` subdomain whose
	// labels vary with the organization, project and environment, so the mirror
	// there is matched by shape like the others.
	/^https:\/\/([a-z0-9-]+\.)+choreoapps\.dev$/,
	// Wasmer Edge project host used by the full Node mirror.
	/^https:\/\/[a-z0-9-]+\.wasmer\.app$/,
	// Default host assigned to each alwaysdata account and Node site.
	/^https:\/\/[a-z0-9-]+\.alwaysdata\.net$/,
	/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/,
]

function isAllowedOrigin(origin) {
	return ALLOWED_ORIGIN_PATTERNS.some((pattern) => pattern.test(origin))
}

const UPSTREAMS = [
	{ prefix: "/verify-api", host: "https://verify-api.proton.me" },
	{ prefix: "/verify", host: "https://verify.proton.me" },
]
const DEFAULT_UPSTREAM = "https://vpn-api.proton.me"

/**
 * Cloudflare edge error statuses. Proton blackholes egress it distrusts by
 * answering with one of these — currently a fake 525 carrying Cloudflare's
 * compact "error code" body, served only to requests whose CF-Worker header
 * names this deployment's zone — so anything in this range means "this
 * network is being blocked", not "the API is down".
 */
const EDGE_ERROR_STATUSES = new Set([521, 522, 523, 525, 526])

/**
 * Headers the browser must be allowed to read, on top of the safelisted ones.
 *
 * The quota headers are informational — the page shows how many refreshes are
 * left rather than guessing — and are never trusted as input on the way back in.
 */
const EXPOSED_RESPONSE_HEADERS = [
	"x-pvpn-quota",
	"x-pvpn-quota-limit",
	"x-pvpn-quota-remaining",
	"x-pvpn-quota-reset",
	"x-pvpn-quota-state",
]

const STRIPPED_RESPONSE_HEADERS = new Set([
	"content-security-policy",
	"content-security-policy-report-only",
	"x-frame-options",
	"content-encoding",
	"content-length",
	"transfer-encoding",
	"connection",
	"set-cookie",
])

const FORWARDED_REQUEST_HEADERS = [
	"accept",
	"authorization",
	"content-type",
	"x-pm-appversion",
	"x-pm-apiversion",
	"x-pm-uid",
	"x-pm-locale",
	"x-pm-human-verification-token",
	"x-pm-human-verification-token-type",
	"user-agent",
]

function corsHeaders(origin) {
	const headers = {
		"access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
		"access-control-allow-headers": FORWARDED_REQUEST_HEADERS.join(", "),
		// Short on purpose: a browser caches a failed preflight too, and a whole
		// day of poisoned cache outlives any fix deployed here.
		"access-control-max-age": "600",
		vary: "Origin",
	}
	// Echo the caller's origin, never a substitute. Answering an unknown origin
	// with an allowed one produced the confusing "does not match" browser error
	// instead of a plain "origin not allowed".
	if (isAllowedOrigin(origin)) {
		headers["access-control-allow-origin"] = origin
	}
	return headers
}

function resolveUpstream(pathname) {
	for (const upstream of UPSTREAMS) {
		if (pathname === upstream.prefix || pathname.startsWith(`${upstream.prefix}/`)) {
			return `${upstream.host}${pathname.slice(upstream.prefix.length) || "/"}`
		}
	}
	return `${DEFAULT_UPSTREAM}${pathname}`
}

/**
 * Handles one proxied request.
 *
 * @param pathnameOverride Path to forward upstream, used when the proxy is
 *   mounted under a prefix by `server.ts`. Without it the request path is taken
 *   as-is, which is what the standalone deployment needs.
 * @param context Quota storage and the signing secret for this deployment.
 *   Omitting it disables the quotas, which is what the standalone proxy used by
 *   the desktop and Android clients wants: those hold their own session and are
 *   not the button-spamming case this guards against.
 */
async function handleProxyRequest(
	request,
	pathnameOverride,
	context,
) {
	const origin = request.headers.get("origin") ?? ""
	const cors = corsHeaders(origin)
	cors["access-control-expose-headers"] = EXPOSED_RESPONSE_HEADERS.join(", ")
	// The quota cookie only travels on same-origin calls, where credentials are
	// sent by default; the header lets the cross-origin fallback work too.
	if (cors["access-control-allow-origin"]) {
		cors["access-control-allow-credentials"] = "true"
	}

	if (request.method === "OPTIONS") {
		return new Response(null, { status: 204, headers: cors })
	}

	const incoming = new URL(request.url)
	// The Vercel deployment cannot route beyond the literal `/api` path, so its
	// client sends the real Proton path in this query parameter instead.
	// Accepting it here as well keeps every copy of the proxy interchangeable: a
	// caller holding the other URL form gets an answer instead of Proton's
	// "path not found" for the proxy root. The parameter is private routing
	// metadata and is never forwarded upstream.
	const queryPath = incoming.searchParams.get("__path")
	const pathname = queryPath
		? queryPath.startsWith("/")
			? queryPath
			: `/${queryPath}`
		: (pathnameOverride ?? incoming.pathname)
	if (queryPath) incoming.searchParams.delete("__path")

	if (pathname === "/warp/reg") {
		// Removed in this standalone build: warp registration needs
		// ../src/lib/warp-masque.js, which lives outside proxy/ and is not
		// part of the import closure. apiserver guest login never calls it.
		return new Response(
			JSON.stringify({ Code: 0, Error: "warp registration not included in this build" }),
			{ status: 404, headers: { ...cors, "content-type": "application/json" } },
		)
	}

	// Tells which build is actually live and whether this caller's origin would
	// be accepted, without having to trigger a real CORS failure to find out.
	if (pathname === "/__proxy/health") {
		return new Response(
			JSON.stringify({
				build: PROXY_BUILD,
				origin,
				originAllowed: isAllowedOrigin(origin),
				relayConfigured: Boolean(context?.relaySecret),
				relayFallback: Boolean(context?.relayUrl && context?.relaySecret),
			}),
			{ status: 200, headers: { ...cors, "content-type": "application/json" } },
		)
	}
	// The visitor's own address, echoed straight back.
	//
	// Answered above the quota gate on purpose. The gate hashes the caller
	// address and writes it to the store, and the whole point of this endpoint
	// is that the server keeps nothing: the address is read off the request,
	// put in the response and forgotten with it. Nothing here logs, counts or
	// stores, and no cookie is issued.
	if (pathname === "/__proxy/whoami") {
		// Cloudflare resolves the country at the edge for free, and Vercel sets
		// its own header. Every other runtime leaves this empty and the page asks
		// a geolocation API instead, which is why the field may come back blank
		// rather than the endpoint pretending to know.
		const edgeCountry = (
			request.headers.get("cf-ipcountry") ??
			request.headers.get("x-vercel-ip-country") ??
			""
		).toUpperCase()

		return new Response(
			JSON.stringify({
				ip: clientAddress(request, context?.address ?? ""),
				// XX and T1 are Cloudflare's "unknown" and "Tor" placeholders, not
				// countries; reporting them as such would be a lie the page cannot
				// detect.
				country: edgeCountry === "XX" || edgeCountry === "T1" ? "" : edgeCountry,
			}),
			{
				status: 200,
				headers: {
					...cors,
					"content-type": "application/json",
					// No shared cache may hold one visitor's address and hand it to
					// the next one.
					"cache-control": "no-store, no-cache, must-revalidate, private",
				},
			},
		)
	}

	// Everything below this point may be rate limited. The gate decides before
	// the call goes anywhere, so a caller over quota never touches Proton.
	const gate = await openQuotaGate(request, pathname, {
		store: context?.store ?? null,
		secret: context?.secret || FALLBACK_SECRET,
		relaySecret: context?.relaySecret ?? "",
		address: context?.address ?? "",
	})

	const withGateHeaders = (headers) => {
		for (const [name, value] of Object.entries(gate.headers)) headers.set(name, value)
		if (gate.setCookie) headers.append("set-cookie", gate.setCookie)
		return headers
	}

	if (gate.blocked) {
		return new Response(gate.blocked.body, {
			status: gate.blocked.status,
			headers: withGateHeaders(new Headers({ ...cors, "content-type": "application/json" })),
		})
	}

	const target = `${resolveUpstream(pathname)}${incoming.search}`

	const headers = new Headers()
	for (const name of FORWARDED_REQUEST_HEADERS) {
		const value = request.headers.get(name)
		if (value) headers.set(name, value)
	}

	// Read once: the relay retry below needs the same body, and a request body
	// cannot be consumed twice.
	const body = ["GET", "HEAD"].includes(request.method) ? undefined : await request.text()

	let upstreamResponse
	try {
		upstreamResponse = await fetch(target, {
			method: request.method,
			headers,
			body,
			redirect: "follow",
		})
	} catch (error) {
		// A failed call still counts as an attempt, so an unreachable upstream
		// cannot be used as an unmetered retry loop.
		await gate.commit(502, "")
		return new Response(JSON.stringify({ Code: 0, Error: `Upstream unreachable: ${error}` }), {
			status: 502,
			headers: withGateHeaders(new Headers({ ...cors, "content-type": "application/json" })),
		})
	}

	// An edge error means this deployment's egress is being blocked, not that
	// the API is down: a configured sibling gets one retry from its own
	// network. The signed relay header proves the caller's address, so the
	// sibling counts the visitor rather than this deployment's address. The
	// client cannot inject the header itself — it is not on the forwarded
	// allowlist — and without the shared secret the honest edge error stands.
	if (
		context?.relayUrl &&
		context.relaySecret &&
		EDGE_ERROR_STATUSES.has(upstreamResponse.status)
	) {
		const address = clientAddress(request, context.address ?? "")
		if (address) {
			const relayHeaders = new Headers(headers)
			relayHeaders.set(
				"x-pvpn-relay",
				`${address}.${await relayProof(address, context.relaySecret)}`,
			)
			try {
				upstreamResponse = await fetch(`${context.relayUrl}${pathname}${incoming.search}`, {
					method: request.method,
					headers: relayHeaders,
					body,
					redirect: "follow",
				})
			} catch {
				// An unreachable relay is no worse than the block that triggered it:
				// the original edge error is the answer either way.
			}
		}
	}

	const responseHeaders = new Headers(cors)
	for (const [name, value] of upstreamResponse.headers) {
		const lower = name.toLowerCase()
		if (STRIPPED_RESPONSE_HEADERS.has(lower)) continue
		// Proton sets its own CORS headers on some endpoints; copying them would
		// overwrite ours and reject the page.
		if (lower.startsWith("access-control-")) continue
		responseHeaders.set(name, value)
	}

	// Read as text rather than bytes: the quota gate has to look inside the
	// payload to tell a real answer from a captcha challenge, and Proton always
	// speaks JSON here.
	const responseBody = await upstreamResponse.text()
	await gate.commit(upstreamResponse.status, responseBody)

	return new Response(responseBody, {
		status: upstreamResponse.status,
		headers: withGateHeaders(responseHeaders),
	})
}

// ---------------------------------------------------------------------------
// Vercel adapter: Node IncomingMessage/ServerResponse <-> Fetch Request/Response
// ---------------------------------------------------------------------------

/** Headers that must not be copied onto the Fetch Request (undici owns them). */
const ADAPTER_SKIP_HEADERS = new Set([
	"host",
	"content-length",
	"connection",
	"transfer-encoding",
])

/** Reads the request body. Mirrors upstream api-index.ts: a pre-parsed
 *  req.body (Buffer/string/object) wins, otherwise the stream is consumed. */
async function readRequestBody(req) {
	if (req.body !== undefined && req.body !== null) {
		if (Buffer.isBuffer(req.body)) return req.body
		if (typeof req.body === "string") return Buffer.from(req.body)
		return Buffer.from(JSON.stringify(req.body))
	}
	const chunks = []
	for await (const chunk of req) chunks.push(Buffer.from(chunk))
	return chunks.length ? Buffer.concat(chunks) : undefined
}

/**
 * Node serverless entrypoint. The vercel.json rewrite turns
 * /api/<path> into /api?__path=/<path>, which handleProxyRequest reads
 * directly; a direct call to /api/<path> gets its /api prefix stripped here
 * so both URL forms behave the same.
 */
module.exports = async (req, res) => {
	try {
		const host = req.headers.host || "localhost"
		const url = new URL(req.url || "/", `https://${host}`)
		if (!url.searchParams.has("__path")) {
			if (url.pathname === "/api") url.pathname = "/"
			else if (url.pathname.startsWith("/api/")) url.pathname = url.pathname.slice(4)
		}
		const method = req.method || "GET"
		const headers = new Headers()
		for (const [name, value] of Object.entries(req.headers)) {
			if (value === undefined || ADAPTER_SKIP_HEADERS.has(name.toLowerCase())) continue
			if (Array.isArray(value)) value.forEach((v) => headers.append(name, v))
			else headers.set(name, value)
		}
		const body =
			method === "GET" || method === "HEAD" ? undefined : await readRequestBody(req)
		const request = new Request(url.toString(), { method, headers, body })
		const response = await handleProxyRequest(request)

		res.statusCode = response.status
		// set-cookie is appended by the core (quota cookie); Headers iteration
		// would merge it, so it is written back via getSetCookie() instead.
		const setCookies =
			typeof response.headers.getSetCookie === "function"
				? response.headers.getSetCookie()
				: []
		for (const [name, value] of response.headers) {
			if (name.toLowerCase() === "set-cookie") continue
			res.setHeader(name, value)
		}
		if (setCookies.length) res.setHeader("set-cookie", setCookies)
		res.end(await response.text())
	} catch (error) {
		res.statusCode = 502
		res.setHeader("content-type", "application/json")
		res.end(JSON.stringify({ Code: 0, Error: `Proxy error: ${error}` }))
	}
}
