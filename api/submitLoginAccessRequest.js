import {FieldValue, getFirebaseServices, ApiError, verifyAppCheck} from "../lib/firebase.js";
import {requirePost, sendApiError} from "../lib/http.js";
import {normalizedPhone, sha256} from "../lib/member_auth.js";
import {enforceIpRateLimit} from "../lib/rate_limit.js";

export default async function handler(req, res) {
  if (!requirePost(req, res)) return;

  try {
    const {appCheck, db} = getFirebaseServices();
    await enforceIpRateLimit(db, req, "submit-login-access-request");
    await verifyAppCheck(req, appCheck);

    const fullName = String(req.body?.fullName ?? "").trim();
    const email = String(req.body?.email ?? "").trim().toLowerCase();
    const phone = normalizedPhone(String(req.body?.phone ?? ""));
    const memberId = String(req.body?.memberId ?? "").trim();
    const ghanaCardNumber = String(req.body?.ghanaCardNumber ?? "")
      .trim()
      .toUpperCase();
    const branch = String(req.body?.branch ?? "").trim();
    if (fullName.length < 2 || fullName.length > 120 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        !/^\+233\d{9}$/.test(phone) ||
        memberId.length > 64 ||
        ghanaCardNumber.length < 5 || ghanaCardNumber.length > 40 ||
        !["Adenta Branch", "Adenta Head Office"].includes(branch)) {
      throw new ApiError(
        400,
        "invalid-argument",
        "Check the request details and try again",
      );
    }

    const rateLimitRef = db.collection("loginAccessRateLimits")
      .doc(sha256(phone));
    const now = Date.now();
    const windowStart = now - 60 * 60 * 1000;
    const allowed = await db.runTransaction(async (transaction) => {
      const snapshot = await transaction.get(rateLimitRef);
      const timestamps = (snapshot.data()?.requestTimestamps ?? [])
        .filter((timestamp) => timestamp > windowStart);
      if (timestamps.length >= 3) return false;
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

    await db.collection("loginAccessRequests").add({
      fullName,
      email,
      phone,
      memberId,
      ghanaCardNumber,
      branch,
      status: "pending",
      createdAt: FieldValue.serverTimestamp(),
    });
    return res.status(200).json({submitted: true});
  } catch (error) {
    return sendApiError(res, error);
  }
}
