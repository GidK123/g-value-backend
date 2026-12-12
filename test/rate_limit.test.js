import assert from "node:assert/strict";
import test from "node:test";

import {ApiError, verifyAppCheck} from "../lib/firebase.js";
import {enforceIpRateLimit} from "../lib/rate_limit.js";

function createDb() {
  const documents = new Map();
  return {
    documents,
    collection(name) {
      return {
        doc(id) {
          return {id: `${name}/${id}`};
        },
      };
    },
    async runTransaction(callback) {
      return callback({
        async get(ref) {
          return {
            data: () => documents.get(ref.id),
          };
        },
        set(ref, data) {
          documents.set(ref.id, data);
        },
      });
    },
  };
}

test("App Check missing is logged and skipped", async () => {
  const originalWarn = console.warn;
  const warnings = [];
  console.warn = (message) => warnings.push(message);
  try {
    await verifyAppCheck({headers: {}}, {
      verifyToken() {
        assert.fail("verifyToken must not run without a token");
      },
    });
    await verifyAppCheck({
      headers: {"x-firebase-appcheck": "   "},
    }, {
      verifyToken() {
        assert.fail("verifyToken must not run with a blank token");
      },
    });
  } finally {
    console.warn = originalWarn;
  }

  assert.deepEqual(warnings, [
    "App Check skipped - not configured",
    "App Check skipped - not configured",
  ]);
});

test("App Check verifies a supplied token and rejects invalid tokens", async () => {
  let verifiedToken;
  await verifyAppCheck({headers: {"x-firebase-appcheck": "valid-token"}}, {
    async verifyToken(token) {
      verifiedToken = token;
    },
  });
  assert.equal(verifiedToken, "valid-token");

  await assert.rejects(
    verifyAppCheck({headers: {"x-firebase-appcheck": "invalid-token"}}, {
      async verifyToken() {
        throw new Error("invalid token");
      },
    }),
    (error) => error instanceof ApiError && error.status === 401,
  );
});

test("IP limiter permits ten requests then rejects the eleventh", async () => {
  const db = createDb();
  const req = {headers: {"x-forwarded-for": "192.0.2.1"}};

  for (let count = 0; count < 10; count += 1) {
    await enforceIpRateLimit(db, req, "login");
  }
  await assert.rejects(
    enforceIpRateLimit(db, req, "login"),
    (error) => error instanceof ApiError && error.status === 429,
  );
});

test("IP limiter requires a forwarded client IP", async () => {
  await assert.rejects(
    enforceIpRateLimit(createDb(), {headers: {}}, "login"),
    (error) => error instanceof ApiError && error.status === 400,
  );
});

test("IP limiter discards timestamps older than one minute", async () => {
  const db = createDb();
  const req = {headers: {"x-forwarded-for": "192.0.2.2"}};
  await enforceIpRateLimit(db, req, "login");
  const [key, data] = [...db.documents.entries()][0];
  data.requestTimestamps = [Date.now() - 60 * 1000 - 1];
  db.documents.set(key, data);

  await enforceIpRateLimit(db, req, "login");

  assert.equal(db.documents.get(key).requestTimestamps.length, 1);
});
