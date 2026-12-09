import express from "express";
import axios from "axios";
import cors from "cors";
import dotenv from "dotenv";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import crypto from "node:crypto";
import admin from "firebase-admin";

dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

app.set("trust proxy", 1);
app.use(helmet());
app.use(express.json({ limit: "20kb" }));

app.use(cors({
    origin: "https://delivery.foodnati.com",
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type", "Authorization"]
}));

app.use(rateLimit({
    windowMs: 60 * 1000,
    max: 60
}));

app.use((req, res, next) => {
    res.setHeader("Cache-Control", "no-store");
    next();
});

// ==========================================
// DEBUGGING
// ==========================================

function log(type, message) {
    console.log(
        `[${new Date().toISOString()}] [${type}] ${message}`
    );
}

function safeError(error) {
    const providerCode = error.response?.data?.error;
    const code = (typeof providerCode === "string" ? providerCode : null) || error.code;
    const authHeader = error.response?.headers?.["www-authenticate"] || "";
    const authError = typeof authHeader === "string" ? authHeader.match(/\berror="([a-zA-Z0-9_.-]{1,80})"/)?.[1] : null;
    if (error.response) {
        log("DEBUG", `Provider HTTP: ${error.response.status} | OAuth error: ${typeof providerCode === "string" && /^[a-zA-Z0-9_.-]{1,80}$/.test(providerCode) ? providerCode : "NOT_PROVIDED"} | Auth error: ${authError || "NOT_PROVIDED"}`);
    }

    return {
        status: error.response?.status || null,
        code: typeof code === "string" &&
              /^[a-zA-Z0-9_.-]{1,80}$/.test(code)
            ? code
            : "UNKNOWN_ERROR"
    };
}

// ==========================================
// CONFIGURATION
// ==========================================

const required = [
    "DIGILOCKER_CLIENT_ID",
    "DIGILOCKER_CLIENT_SECRET",
    "DIGILOCKER_REDIRECT_URI",
    "DIGILOCKER_AUTHORIZE_URL",
    "DIGILOCKER_TOKEN_URL",
    "DIGILOCKER_JWKS_URL",
    "DIGILOCKER_ISSUER",
    "FIREBASE_SERVICE_ACCOUNT"
];

const missing = required.filter(
    key => !process.env[key]?.trim()
);

console.log("\n====================================");
console.log(" FOODNATI DIGILOCKER SERVER");
console.log("====================================");

required.forEach(key => {
    if (process.env[key]?.trim()) {
        log("OK", `${key} configured`);
    } else {
        log("MISSING", `${key} not configured`);
    }
});

const CLIENT_ID = process.env.DIGILOCKER_CLIENT_ID;
const CLIENT_SECRET = process.env.DIGILOCKER_CLIENT_SECRET;
const REDIRECT_URI = process.env.DIGILOCKER_REDIRECT_URI;

const AUTHORIZE_URL = process.env.DIGILOCKER_AUTHORIZE_URL;
const TOKEN_URL = process.env.DIGILOCKER_TOKEN_URL;
const JWKS_URL = process.env.DIGILOCKER_JWKS_URL;
const ISSUER = process.env.DIGILOCKER_ISSUER;

const TOKEN_AUTH_METHOD =
    process.env.DIGILOCKER_TOKEN_AUTH_METHOD ||
    "client_secret_post";

function debugConfig(stage) {
    log("DEBUG", JSON.stringify({stage, client_id: CLIENT_ID,
        client_id_length: CLIENT_ID?.length || 0,
        client_id_extra_whitespace: CLIENT_ID !== CLIENT_ID?.trim(),
        client_secret_configured: !!CLIENT_SECRET,
        client_secret_length: CLIENT_SECRET?.length || 0,
        client_secret_extra_whitespace: CLIENT_SECRET !== CLIENT_SECRET?.trim(),
        redirect_uri: REDIRECT_URI, authorize_url: AUTHORIZE_URL,
        token_url: TOKEN_URL, jwks_url: JWKS_URL, issuer: ISSUER,
        scope: process.env.DIGILOCKER_SCOPE || "openid",
        token_auth_method: TOKEN_AUTH_METHOD}));
}
debugConfig("startup");

let firebaseReady = false;

// ==========================================
// FIREBASE
// ==========================================

try {
    if (process.env.FIREBASE_SERVICE_ACCOUNT) {

        const serviceAccount = JSON.parse(
            process.env.FIREBASE_SERVICE_ACCOUNT
        );

        admin.initializeApp({
            credential: admin.credential.cert(serviceAccount)
        });

        firebaseReady = true;

        log("OK", "Firebase Admin initialized");

    } else {
        log("MISSING", "Firebase service account");
    }
} catch {
    log("ERROR", "Firebase initialization failed");
}

// ==========================================
// TEMPORARY OAUTH SESSIONS
// ==========================================

const sessions = new Map();
const results = new Map();

const SESSION_TTL = 10 * 60 * 1000;

setInterval(() => {
    const now = Date.now();

    for (const [key, value] of sessions) {
        if (value.expiresAt < now) sessions.delete(key);
    }

    for (const [key, value] of results) {
        if (value.expiresAt < now) results.delete(key);
    }
}, 60000).unref();

// ==========================================
// FIREBASE AUTHENTICATION
// ==========================================

async function authenticate(req, res, next) {

    if (!firebaseReady) {
        return res.status(503).json({
            success: false,
            error: "FIREBASE_NOT_CONFIGURED"
        });
    }

    try {
        const header = req.headers.authorization || "";

        if (!header.startsWith("Bearer ")) {
            return res.status(401).json({
                success: false,
                error: "AUTH_TOKEN_MISSING"
            });
        }

        req.user = await admin.auth().verifyIdToken(
            header.slice(7),
            true
        );

        next();

    } catch {
        log("ERROR", "Firebase authentication failed");

        res.status(401).json({
            success: false,
            error: "INVALID_AUTH_TOKEN"
        });
    }
}

// ==========================================
// SERVER HEALTH
// ==========================================

app.get("/", (req, res) => {

    res.json({
        service: "Foodnati DigiLocker API",
        server: "RUNNING",
        firebase: firebaseReady ? "READY" : "NOT_READY",
        configuration: missing.length
            ? "INCOMPLETE"
            : "CONFIGURED",
        missing,
        oauthTested: false,
        time: new Date().toISOString()
    });

});

// ==========================================
// HEALTH CHECK
// ==========================================

app.get("/health", (req, res) => {

    const ready = missing.length === 0 && firebaseReady;

    res.status(ready ? 200 : 503).json({
        success: ready,
        status: ready ? "CONFIGURED" : "NOT_READY",
        missing
    });

});

// ==========================================
// START DIGILOCKER VERIFICATION
// ==========================================

app.post("/digilocker/start", authenticate, (req, res) => {

    log("INFO", "DigiLocker authorization requested");

    if (missing.length) {
        return res.status(503).json({
            success: false,
            error: "CONFIGURATION_MISSING",
            missing
        });
    }

    try {

        let returnUrl = null;
        if (typeof req.body?.returnUrl === "string") {
            const candidate = new URL(req.body.returnUrl);
            if (candidate.origin !== "https://delivery.foodnati.com" || candidate.username || candidate.password || candidate.pathname.startsWith("/digilocker/")) return res.status(400).json({success:false,error:"INVALID_RETURN_URL"});
            candidate.searchParams.set("dl_return", "1");
            returnUrl = req.body.androidReturn === true ? "foodnatipartner://digilocker/return" : candidate.href;
        }
        const state = crypto.randomBytes(32)
            .toString("hex");

        const verifier = crypto.randomBytes(48)
            .toString("base64url");

        const challenge = crypto
            .createHash("sha256")
            .update(verifier)
            .digest("base64url");

        const last3 = req.body?.last3;
        if (typeof last3 !== "string" || !/^\d{3}$/.test(last3)) return res.status(400).json({success:false,error:"INVALID_LAST3"});
        for (const [id, old] of results) if (old.uid === req.user.uid) results.delete(id);
        for (const [key, old] of sessions) if (old.uid === req.user.uid) sessions.delete(key);
        const sessionId = crypto.randomUUID();
        if (returnUrl) { const target = new URL(returnUrl); target.searchParams.set("dl_session", sessionId); returnUrl = target.href; }
        const nonce = crypto.randomBytes(32).toString("hex");

        sessions.set(state, {
            sessionId,
            returnUrl,
            last3,
            startedAt: Math.floor(Date.now() / 1000),
            uid: req.user.uid,
            verifier,
            nonce,
            expiresAt: Date.now() + SESSION_TTL
        });

        results.set(sessionId, {
            uid: req.user.uid,
            status: "pending",
            verified: false,
            expiresAt: Date.now() + SESSION_TTL
        });

        const url = new URL(AUTHORIZE_URL);

        url.searchParams.set("response_type", "code");
        url.searchParams.set("client_id", CLIENT_ID);
        url.searchParams.set("redirect_uri", REDIRECT_URI);
        url.searchParams.set("state", state);
        url.searchParams.set("code_challenge", challenge);
        url.searchParams.set("code_challenge_method", "S256");

        url.searchParams.set("scope", process.env.DIGILOCKER_SCOPE || "openid");
        url.searchParams.set("acr", "aadhaar");
        url.searchParams.set("nonce", nonce);
        url.searchParams.set("purpose", "verification");
        url.searchParams.set("prompt", "login");
        url.searchParams.set("max_age", "0");

        log("SUCCESS", "Authorization URL generated");
        debugConfig("authorize");
        log("DEBUG", JSON.stringify({client_id_sent: url.searchParams.get("client_id"), redirect_uri_sent: url.searchParams.get("redirect_uri"), scope_sent: url.searchParams.get("scope"), response_type: url.searchParams.get("response_type"), acr: url.searchParams.get("acr"), pkce_method: url.searchParams.get("code_challenge_method")}));

        res.json({
            success: true,
            sessionId,
            authorizationUrl: url.toString()
        });

    } catch {
        log("ERROR", "Unable to create authorization URL");

        res.status(500).json({
            success: false,
            error: "AUTHORIZATION_START_FAILED"
        });
    }

});

// ==========================================
// CALLBACK RESPONSE
// ==========================================

function callbackPage(res, success, returnUrl) {
    if (returnUrl && /^foodnatipartner:\/\/digilocker\/return\?dl_session=[a-f0-9-]{36}$/.test(returnUrl)) {
        return res.redirect(303, returnUrl);
    }
    if (returnUrl) return res.redirect(303, returnUrl);

    const title = success
        ? "DigiLocker Connected"
        : "Verification Unsuccessful";

    const message = success
        ? "Return to Foodnati to continue."
        : "Aadhaar verification is not complete. Please return to Foodnati.";

    res.status(success ? 200 : 400).send(`
        <!DOCTYPE html>
        <html>
        <head>
            <meta name="viewport"
                  content="width=device-width, initial-scale=1">
            <title>${title}</title>
        </head>
        <body>
            <main>
                <h2>${title}</h2>
                <p>${message}</p>
                <p>You can close this page.</p>
            </main>
        </body>
        </html>
    `);
}

// ==========================================
// DIGILOCKER CALLBACK
// ==========================================

app.get("/digilocker/callback", async (req, res) => {

    log("INFO", "DigiLocker callback received");

    const { code, state, error } = req.query;
    log("DEBUG", JSON.stringify({callback_path: req.path, code_present: typeof code === "string" && !!code, state_present: typeof state === "string" && !!state, provider_error_present: !!error}));

    const session = typeof state === "string"
        ? sessions.get(state)
        : null;

    if (!session || session.expiresAt < Date.now()) {

        log("ERROR", "Invalid or expired OAuth state");

        return callbackPage(res, false);
    }

    sessions.delete(state);

    const result = results.get(session.sessionId);

    if (!result) {
        return callbackPage(res, false, session.returnUrl);
    }

    if (error || typeof code !== "string" || !code) {

        result.status = "cancelled";
        result.verified = false;

        log("WARNING", "Authorization denied or code missing");

        return callbackPage(res, false, session.returnUrl);
    }

    try {

        result.status = "processing";
        // ==================================
        // EXCHANGE CODE FOR ACCESS TOKEN
        // ==================================

        log("INFO", "Requesting DigiLocker access token");

        const params = new URLSearchParams({
            grant_type: "authorization_code",
            code,
            redirect_uri: REDIRECT_URI,
            code_verifier: session.verifier
        });

        const config = {
            timeout: 20000,
            maxRedirects: 0,
            headers: {
                "Content-Type":
                    "application/x-www-form-urlencoded"
            }
        };

        if (TOKEN_AUTH_METHOD === "client_secret_basic") {

            config.auth = {
                username: CLIENT_ID,
                password: CLIENT_SECRET
            };

        } else if (
            TOKEN_AUTH_METHOD === "client_secret_post"
        ) {

            params.set("client_id", CLIENT_ID);
            params.set("client_secret", CLIENT_SECRET);

        } else {
            throw new Error("Unsupported token auth method");
        }

        debugConfig("token_exchange");
        log("DEBUG", JSON.stringify({method: "POST", content_type: config.headers["Content-Type"], grant_type: params.get("grant_type"), client_id_sent: config.auth?.username || params.get("client_id"), redirect_uri_sent: params.get("redirect_uri"), parameter_names: [...params.keys()], basic_auth_used: !!config.auth, code_present: !!params.get("code"), verifier_present: !!params.get("code_verifier")}));
        const tokenResponse = await axios.post(
            TOKEN_URL,
            params.toString(),
            config
        );

        log("OK", "Token endpoint responded successfully");
        log("DEBUG", JSON.stringify({token_http_status: tokenResponse.status, access_token_present: !!tokenResponse.data?.access_token, id_token_present: !!tokenResponse.data?.id_token, token_type: tokenResponse.data?.token_type === "Bearer" ? "Bearer" : "OTHER"}));
        const idToken = tokenResponse.data?.id_token;
        function requireCheck(condition, code) {
            if (!condition) {
                const err = new Error(code);
                err.code = code;
                throw err;
            }
        }
        function parsePart(part, code) {
            try {
                const value = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
                requireCheck(value && typeof value === "object" && !Array.isArray(value), code);
                return value;
            } catch (_) {
                requireCheck(false, code);
            }
        }
        requireCheck(typeof idToken === "string" && idToken.length > 0, "ID_TOKEN_MISSING");
        log("INFO", "Validating ID token signature and claims");
        const parts = idToken.split(".");
        log("INFO", `ID token segment count: ${parts.length}`);
        requireCheck(parts.length !== 5, "ENCRYPTED_ID_TOKEN_UNSUPPORTED");
        requireCheck(parts.length === 3 && parts.every(p => /^[A-Za-z0-9_-]+$/.test(p)), "INVALID_JWT_FORMAT");
        const header = parsePart(parts[0], "INVALID_JWT_HEADER");
        requireCheck(header.alg === "RS256", "JWT_ALGORITHM_UNSUPPORTED");
        const kidAbsent = header.kid == null || header.kid === "";
        requireCheck(kidAbsent || (typeof header.kid === "string" && header.kid.trim().length > 0), "JWT_KID_INVALID");
        log("INFO", `JWT kid classification: ${header.kid === null ? "null" : header.kid === undefined ? "absent" : header.kid === "" ? "empty" : typeof header.kid}`);
        if (kidAbsent) log("INFO", "JWT kid unavailable; checking compatible JWKS keys");
        requireCheck(header.crit === undefined && header.b64 !== false, "JWT_HEADER_UNSUPPORTED");
        log("OK", "JWT header validated");
        requireCheck(new URL(JWKS_URL).protocol === "https:", "JWKS_HTTPS_REQUIRED");
        log("INFO", "Fetching JWKS signing keys");
        const jwks = await axios.get(JWKS_URL, { timeout: 10000, maxRedirects: 0 });
        requireCheck(Array.isArray(jwks.data?.keys), "JWKS_INVALID_RESPONSE");
        const candidates = jwks.data.keys.filter(k =>
            k && k.kty === "RSA" &&
            (!k.use || k.use === "sig") &&
            (!k.alg || k.alg === "RS256") &&
            (k.key_ops === undefined || (Array.isArray(k.key_ops) && k.key_ops.includes("verify"))) &&
            (kidAbsent || k.kid === header.kid)
        );
        log("INFO", `Compatible signing keys: ${candidates.length}`);
        requireCheck(candidates.length > 0, "JWT_SIGNING_KEY_NOT_FOUND");
        const valid = candidates.some(key => {
            try {
                return crypto.verify("RSA-SHA256", Buffer.from(parts[0] + "." + parts[1]), crypto.createPublicKey({key, format: "jwk"}), Buffer.from(parts[2], "base64url"));
            } catch (_) {
                return false;
            }
        });
        requireCheck(valid, "JWT_SIGNATURE_INVALID");
        log("OK", "JWT signature validated");
        const claims = parsePart(parts[1], "INVALID_JWT_PAYLOAD");
        const now = Math.floor(Date.now() / 1000);
        const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
        requireCheck(claims.iss === ISSUER, "JWT_ISSUER_MISMATCH");
        requireCheck(audiences.includes(CLIENT_ID), "JWT_AUDIENCE_MISMATCH");
        requireCheck(!(audiences.length > 1 && claims.azp !== CLIENT_ID) && !(claims.azp && claims.azp !== CLIENT_ID), "JWT_AZP_MISMATCH");
        requireCheck(Number.isFinite(claims.exp) && claims.exp > now, "JWT_EXPIRY_INVALID");
        requireCheck(Number.isFinite(claims.iat) && claims.iat <= now + 60, "JWT_IAT_INVALID");
        requireCheck(claims.nbf === undefined || (Number.isFinite(claims.nbf) && claims.nbf <= now), "JWT_NBF_INVALID");
        requireCheck(typeof claims.nonce === "string", "JWT_NONCE_MISSING");
        requireCheck(claims.nonce === session.nonce, "JWT_NONCE_MISMATCH");
        requireCheck(typeof claims.sub === "string" && !!claims.sub, "JWT_SUBJECT_MISSING");
        log("OK", "JWT claims validated");
        console.log(
    "[DIGILOCKER] Available fields:",
    Object.keys(claims)
);
        // Provider documents acr=aadhaar returning verified ACR data in the signed ID token.
        const masked = claims.masked_aadhaar;
        const fullName = typeof claims.given_name === "string" ? claims.given_name.trim() : "";
        requireCheck(typeof masked === "string" && /^[xX*]{8}\d{4}$/.test(masked), "AADHAAR_CLAIM_MISSING");
        requireCheck(Number.isFinite(claims.auth_time) && claims.auth_time >= session.startedAt - 5 && claims.auth_time <= now + 60, "FRESH_AUTH_REQUIRED");
        requireCheck(masked.slice(-3) === session.last3, "AADHAAR_LAST3_MISMATCH");
        requireCheck(fullName.length > 0 && fullName.length <= 200, "PROFILE_NAME_MISSING");
        requireCheck(claims.acr === undefined || claims.acr === "aadhaar", "AADHAAR_ACR_MISMATCH");
        const optional = key => typeof claims[key] === "string" && claims[key].trim() ? claims[key].trim().slice(0, 500) : null;
        result.identity = { full_name: fullName, masked_aadhaar: "XXXXXXXX" + masked.slice(-4), birthdate: optional("birthdate"), gender: optional("gender"), phone_number: optional("phone_number"), email: optional("email"), pan_number: optional("pan_number"), driving_licence: optional("driving_licence"), verified_at: new Date().toISOString() };
        if (results.get(session.sessionId) !== result) return callbackPage(res, false, session.returnUrl);
        result.status = "verified";
        result.verified = true; // Aadhaar-linked authentication, not full-number matching.
        result.expiresAt = Date.now() + SESSION_TTL;
        log("OK", "Aadhaar-linked identity received");
        return callbackPage(res, true, session.returnUrl);

    } catch (error) {

        const details = safeError(error);

        log(
            "ERROR",
            `DigiLocker API failed | HTTP: ${
                details.status || "N/A"
            } | Code: ${details.code}`
        );

        result.status = "failed";
        result.verified = false;
        result.error = details.code;

        return callbackPage(res, false, session.returnUrl);
    }

});

// ==========================================
// CHECK VERIFICATION STATUS
// ==========================================

app.get(
    "/digilocker/status/:sessionId",
    authenticate,
    (req, res) => {

        const result = results.get(req.params.sessionId);

        if (
            !result ||
            result.uid !== req.user.uid ||
            result.expiresAt < Date.now()
        ) {
            return res.status(404).json({
                success: false,
                verified: false,
                error: "SESSION_NOT_FOUND"
            });
        }

        res.json({
            success: true,
            status: result.status,
            verified: result.verified === true,
            identity: result.verified === true ? result.identity : null,
            documentCount: result.documentCount || 0,
            error: result.error || null
        });

    }
);

// ==========================================
// ROUTE NOT FOUND
// ==========================================

app.post("/digilocker/remove/:sessionId", authenticate, (req,res) => {
    const id = req.params.sessionId;
    const result = results.get(id);
    if (result && result.uid !== req.user.uid) return res.sendStatus(403);
    if (result) results.delete(id);
    for (const [state, session] of sessions) if (session.sessionId === id && session.uid === req.user.uid) sessions.delete(state);
    res.json({success:true});
});

app.use((req, res) => {

    res.status(404).json({
        success: false,
        error: "ROUTE_NOT_FOUND"
    });

});

// ==========================================
// GLOBAL ERROR HANDLER
// ==========================================

app.use((error, req, res, next) => {

    log("ERROR", "Unhandled server request error");

    res.status(500).json({
        success: false,
        error: "INTERNAL_SERVER_ERROR"
    });

});

// ==========================================
// START SERVER
// ==========================================

app.listen(PORT, "0.0.0.0", () => {

    log("SUCCESS", `Server running on port ${PORT}`);

    if (!missing.length && firebaseReady) {

        log("OK", "Required configuration available");

        log(
            "INFO",
            "Live DigiLocker authorization not yet tested"
        );

    } else {

        log("WARNING", "Server configuration incomplete");

        log("MISSING", missing.join(", ") || "Firebase");

    }

});
