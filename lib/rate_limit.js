import {createHash} from "node:crypto";
import {FieldValue} from "firebase-admin/firestore";
import {ApiError} from "./firebase.js";

const WINDOW_MS = 60 * 1000;
const MAX_REQUESTS = 10;

export async function enforceIpRateLimit(db, req, scope) {
  const forwardedFor = req.headers["x-forwarded-for"];
  const forwardedIps = typeof forwardedFor === "string"
    ? forwardedFor.split(",")
    : [];
  const ip = forwardedIps[forwardedIps.length - 1]?.trim();
  if (!ip) {
    throw new ApiError(
      400,
      "invalid-argument",
      "Could not determine request IP",
    );
  }

  const key = createHash("sha256").update(`${scope}:${ip}`).digest("hex");
  const rateLimitRef = db.collection("apiRateLimits").doc(key);
  const now = Date.now();
  const windowStart = now - WINDOW_MS;
  const allowed = await db.runTransaction(async (transaction) => {
    const snapshot = await transaction.get(rateLimitRef);
    const existing = snapshot.data()?.requestTimestamps;
    const timestamps = Array.isArray(existing)
      ? existing.filter((timestamp) => timestamp > windowStart)
      : [];
    if (timestamps.length >= MAX_REQUESTS) return false;
    transaction.set(rateLimitRef, {
      requestTimestamps: [...timestamps, now],
      updatedAt: FieldValue.serverTimestamp(),
    });
    return true;
  });

  if (!allowed) {
    throw new ApiError(
      429,
      "resource-exhausted",
      "Too many requests. Try again later.",
    );
  }
}
